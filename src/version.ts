// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { createRequire } from 'node:module';

const requirePkg = createRequire(import.meta.url);
const pkg = requirePkg('../package.json') as {
  readonly name: string;
  readonly version: string;
};

export const PACKAGE_NAME = pkg.name;
export const PACKAGE_VERSION = pkg.version;
