// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export { PACKAGE_NAME, PACKAGE_VERSION } from './version.js';
export {
  DEFAULT_PROXY_DEFAULTS,
  loadRuntimeConfig,
  normalizeNpmUrl,
  parseBoolEnv,
  parseCsvEnv,
  type ApprovalMode,
  type NpmInstanceConfig,
  type ProxyDefaults,
  type RuntimeConfig,
  type ToolsetProfile,
} from './config/inventory.js';
export {
  EXIT_CONFIG,
  EXIT_NETWORK,
  EXIT_OK,
  EXIT_RUNTIME,
  EXIT_SECURITY,
  NpmApiError,
  NpmAuthError,
  NpmConfigError,
  NpmMcpError,
  NpmSecurityError,
  NpmTransportError,
  NpmValidationError,
} from './security/errors.js';
export { assertSecureFile, readSecureTextFile } from './security/fileGuard.js';
export { isBlockedNonPublicIp } from './security/ipCidr.js';
export {
  REDACTED,
  SENSITIVE_KEYS,
  redactErrorMessage,
  redactOutbound,
} from './security/redactor.js';
export {
  NPM_DOCS_ORIGIN,
  NPM_SITEMAP_URL,
  NVD_CVE_API_URL,
  assertAllowedDocsUrl,
  assertAllowedNvdUrl,
  assertAllowedSitemapUrl,
  safeExternalFetch,
} from './security/ssrfGuard.js';
export {
  hasControlCharacters,
  validateDomainNames,
  validateEmail,
  validateForwardScheme,
  validateHostOrIp,
  validateHostname,
  validateIpOrCidr,
  validateLocationPath,
  validatePort,
  validatePositiveId,
  validateRedirectCode,
  validateSettingId,
} from './security/validators.js';
export { InstanceCircuitBreaker, type CircuitState } from './client/circuitBreaker.js';
export { NpmClient, verifyCertPin } from './client/npmClient.js';
export { decodeBase32, generateTotpCode } from './client/totp.js';
export {
  UPDATE_FIELDS,
  ResourceUpdateMutex,
  buildLetsEncryptPayload,
  isVersionAtLeast,
  mergeUpdatePayload,
  parseNpmVersionResponse,
  supportsNativeRestLogs,
} from './client/versionCompat.js';
export {
  MAX_LOCAL_LOG_BYTES,
  MAX_LOCAL_LOG_LINES,
  fetchAdaptiveLogSources,
  fetchAdaptiveLogTail,
  listLocalLogFiles,
  readLocalProxyHostLogs,
} from './logs/nginxLogReader.js';
export { formatHelpText, formatInventoryTemplate, runCli } from './cli.js';
