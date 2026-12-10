/**
 * @onlydns/cli - Official Command-Line Interface for OnlyDNS API (onlydns.com).
 */

export {
  runCli,
  parseArgs,
  createClient,
  showHelp,
  formatRecordsTable,
  formatDnssecStatus,
  formatTsigKeysList,
  formatDomainTsigPermissions,
  formatHistoryTable,
  formatChangesSince,
  changesSinceJson,
  RESTORE_EFFECT,
  formatLocalTime,
  cmdDomains,
  cmdRecords,
  cmdHistory,
  cmdDnssec,
  cmdTsig,
  cmdConfig,
} from './cli.js';

export type {
  CliOptions,
  ParsedArgs,
} from './cli.js';

export {
  getConfigDir,
  getConfigFilePath,
  loadConfig,
  saveConfig,
  getStoredApiToken,
  getApiKey,
  setApiKey,
  clearConfig,
} from './config.js';

export type {
  OnlyDNSConfigFile,
} from './config.js';
