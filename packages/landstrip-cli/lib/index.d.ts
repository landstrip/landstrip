// SPDX-License-Identifier: Apache-2.0

/**
 * Canonical path to the native landstrip binary in an official Landstrip
 * package.
 *
 * @throws if the target is unsupported, the binary is missing, or ownership
 * cannot be verified.
 */
export function binaryPath(platform?: string, arch?: string): string;

/** Name of the binary package for the given platform. */
export function packageName(platform?: string, arch?: string): string;
