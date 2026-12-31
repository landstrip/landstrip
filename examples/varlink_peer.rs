// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Socket and named pipe I/O for scripts/check-varlink.sh.

use anyhow::{Result, bail, ensure};
use landstrip_protocol::frame::{Frame, MAX_REPLY_BYTES};
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream as Stream};
#[cfg(windows)]
use std::{fs::File as Stream, os::windows::fs::OpenOptionsExt};

fn connect(name: &str) -> io::Result<Stream> {
    // The script bounds the whole exchange, including listener startup.
    loop {
        #[cfg(unix)]
        let result = Stream::connect(name);
        #[cfg(windows)]
        let result = {
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
            };
            Stream::options()
                .access_mode(FILE_READ_DATA | FILE_WRITE_DATA)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(format!(r"\\.\pipe\{name}"))
        };
        match result {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) => {}
            #[cfg(windows)]
            Err(e)
                if e.raw_os_error()
                    == Some(windows_sys::Win32::Foundation::ERROR_PIPE_BUSY.cast_signed()) => {}
            other => return other,
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn frame(reader: &mut impl BufRead, limit: u64) -> Result<Value> {
    let mut bytes = Vec::new();
    reader.take(limit).read_until(0, &mut bytes)?;
    ensure!(
        bytes.pop() == Some(0),
        "missing, oversized or unterminated frame"
    );
    let value: Value = serde_json::from_slice(&bytes)?;
    ensure!(value.is_object(), "expected a Varlink object");
    Ok(value)
}

fn respond(mut reader: BufReader<impl Read + Write>, fixture: &Value) -> Result<()> {
    let request = frame(&mut reader, 1024)?;
    ensure!(
        request == fixture["request"],
        "unexpected request: {request}"
    );
    ensure!(reader.buffer().is_empty(), "extra request bytes");
    reader
        .get_mut()
        .write_all(&Frame::success(&fixture["parameters"])?)?;
    ensure!(reader.read(&mut [0])? == 0, "unexpected second request");
    Ok(())
}

#[cfg(unix)]
fn mock(name: &str, fixture: &Value) -> Result<()> {
    let listener = UnixListener::bind(name)?;
    println!("ready");
    respond(BufReader::new(listener.accept()?.0), fixture)
}

#[cfg(windows)]
fn mock(name: &str, fixture: &Value) -> Result<()> {
    use std::sync::mpsc;
    use std::time::Instant;

    let (tx, rx) = mpsc::channel();
    let pipe = name.to_owned();
    let fixture = fixture.clone();
    thread::spawn(move || {
        let reply = tx.clone();
        let result = landstrip_windows::Pipe::serve(&pipe, 2, move |client| {
            client.set_read_deadline(Instant::now() + Duration::from_secs(15));
            let mut reader = BufReader::new(client);
            // The readiness connection closes without sending a request.
            if !reader.fill_buf()?.is_empty() {
                let _ = reply.send(respond(reader, &fixture));
            }
            Ok(())
        });
        let _ = tx.send(result);
    });
    drop(connect(name)?);
    println!("ready");
    rx.recv()?
}

fn incomplete(mut stream: Stream, request: &Value) -> Result<()> {
    serde_json::to_writer(&mut stream, request)?;
    // Keep the connection active without ever finishing the frame.
    loop {
        thread::sleep(Duration::from_millis(250));
        match stream.write_all(b" ") {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => break,
            Err(e) => return Err(e.into()),
        }
    }
    ensure!(stream.read(&mut [0])? == 0, "reply to incomplete request");
    Ok(())
}

fn exchange(mut stream: Stream, calls: &[Value]) -> Result<()> {
    let mut requests = Vec::new();
    for call in calls {
        requests.extend(Frame::encode(call)?);
    }
    let (prefix, rest) = requests
        .split_at_checked(12)
        .ok_or_else(|| anyhow::anyhow!("short request"))?;
    stream.write_all(prefix)?;
    stream.write_all(rest)?;
    let mut reader = BufReader::new(stream);
    for call in calls {
        if call["oneway"] != true {
            println!("{}", frame(&mut reader, MAX_REPLY_BYTES)?);
        }
    }
    ensure!(reader.buffer().is_empty(), "unexpected extra reply");
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_default();
    if mode == "reply" {
        let mut input = io::stdin().lock();
        let reply = frame(&mut input, 64 * 1024)?;
        ensure!(input.fill_buf()?.is_empty(), "extra CLI output");
        println!("{reply}");
        return Ok(());
    }
    let Some(name) = args.next() else {
        bail!("missing endpoint")
    };
    let input = io::stdin().lock();
    match mode.as_str() {
        "mock" => mock(&name, &serde_json::from_reader(input)?),
        "incomplete" => incomplete(connect(&name)?, &serde_json::from_reader(input)?),
        "exchange" => exchange(
            connect(&name)?,
            &serde_json::from_reader::<_, Vec<Value>>(input)?,
        ),
        _ => bail!("unknown peer operation: {mode}"),
    }
}
