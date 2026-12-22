// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export const EXIT_OK = 0;
export const EXIT_RUNTIME = 1;
export const EXIT_CONFIG = 2;
export const EXIT_NETWORK = 4;
export const EXIT_SECURITY = 6;

export class NpmMcpError extends Error {
  readonly code: string;
  readonly exitCode: number;
  readonly status?: number;

  constructor(options: {
    readonly message: string;
    readonly code: string;
    readonly exitCode: number;
    readonly status?: number;
  }) {
    super(options.message);
    this.name = 'NpmMcpError';
    this.code = options.code;
    this.exitCode = options.exitCode;
    if (options.status !== undefined) {
      this.status = options.status;
    }
  }
}

export class NpmConfigError extends NpmMcpError {
  constructor(message: string, code = 'CONFIG_ERROR') {
    super({ message, code, exitCode: EXIT_CONFIG });
    this.name = 'NpmConfigError';
  }
}

export class NpmValidationError extends NpmMcpError {
  constructor(message: string, code = 'VALIDATION_ERROR') {
    super({ message, code, exitCode: EXIT_CONFIG });
    this.name = 'NpmValidationError';
  }
}

export class NpmSecurityError extends NpmMcpError {
  constructor(message: string, code = 'SECURITY_BLOCKED') {
    super({ message, code, exitCode: EXIT_SECURITY });
    this.name = 'NpmSecurityError';
  }
}

export class NpmAuthError extends NpmMcpError {
  constructor(message: string, status?: number) {
    super({
      message,
      code: 'AUTH_ERROR',
      exitCode: EXIT_NETWORK,
      ...(status !== undefined ? { status } : {}),
    });
    this.name = 'NpmAuthError';
  }
}

export class NpmTransportError extends NpmMcpError {
  constructor(message: string, code = 'TRANSPORT_ERROR', status?: number) {
    super({
      message,
      code,
      exitCode: EXIT_NETWORK,
      ...(status !== undefined ? { status } : {}),
    });
    this.name = 'NpmTransportError';
  }
}

export class NpmApiError extends NpmMcpError {
  constructor(message: string, status: number) {
    super({ message, code: 'NPM_API_ERROR', exitCode: EXIT_RUNTIME, status });
    this.name = 'NpmApiError';
  }
}
