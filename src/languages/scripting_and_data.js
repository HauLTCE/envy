import { stripComments } from '../comments.js';
import { runRegexRules } from './helpers.js';

function makeRuleScanner(commentStyle, rules) {
  return ({ content, file, language }) => {
    const code = stripComments(content, commentStyle);
    const rawLines = content.replace(/\r\n/g, '\n').split('\n');
    return runRegexRules({ code, rawLines, file, language, rules });
  };
}

// Common POSIX/Bash shell variable filters to ignore standard shell builtins
const SHELL_BUILTINS = new Set([
  'PATH', 'HOME', 'USER', 'SHELL', 'PWD', 'OLDPWD', 'IFS', 'UID', 'EUID', 'PPID',
  'RANDOM', 'LINENO', 'SECONDS', 'BASH_SOURCE', 'BASH_VERSION', 'ZSH_VERSION',
  'SHLVL', 'TERM', 'LANG', 'LC_ALL', 'TMPDIR', 'HOSTNAME', 'OSTYPE', 'MACHTYPE',
  'FUNCNAME', 'PIPESTATUS', 'REPLY', 'OPTARG', 'OPTIND', 'COLUMNS', 'LINES',
  'PS1', 'PS2', 'PS4', 'STATUS', 'ARGV', 'ARGC',
]);

const shellFilter = (name) => !SHELL_BUILTINS.has(name) && /^[A-Z][A-Z0-9_]{2,}$/.test(name);

const SHELL_RULES = [
  { patternName: 'shell_required_param', regex: /\$\{([A-Z][A-Z0-9_]{2,}):\?([^}]*)\}/g, isGuard: true, filter: shellFilter },
  { patternName: 'shell_default_param', regex: /\$\{([A-Z][A-Z0-9_]{2,})(?::-|-)([^}]*)\}/g, fallbackGroup: 2, filter: shellFilter },
  { patternName: 'shell_braced_var', regex: /\$\{([A-Z][A-Z0-9_]{2,})\}/g, filter: shellFilter },
  { patternName: 'shell_var', regex: /\$([A-Z][A-Z0-9_]{2,})\b/g, filter: shellFilter },
];

export const SCRIPTING_AND_DATA_LANGUAGES = [
  {
    id: 'bash',
    name: 'Bash',
    category: 'shell',
    extensions: ['.sh', '.bash'],
    scan: makeRuleScanner('hash', SHELL_RULES),
  },
  {
    id: 'zsh',
    name: 'Zsh',
    category: 'shell',
    extensions: ['.zsh'],
    scan: makeRuleScanner('hash', SHELL_RULES),
  },
  {
    id: 'fish',
    name: 'Fish Shell',
    category: 'shell',
    extensions: ['.fish'],
    scan: makeRuleScanner('hash', [
      { patternName: 'fish_var', regex: /\$([A-Z][A-Z0-9_]{2,})\b/g, filter: shellFilter },
    ]),
  },
  {
    id: 'ksh',
    name: 'KornShell (ksh)',
    category: 'shell',
    extensions: ['.ksh'],
    scan: makeRuleScanner('hash', SHELL_RULES),
  },
  {
    id: 'csh',
    name: 'C Shell (csh/tcsh)',
    category: 'shell',
    extensions: ['.csh', '.tcsh'],
    scan: makeRuleScanner('hash', SHELL_RULES),
  },
  {
    id: 'powershell',
    name: 'PowerShell',
    category: 'shell',
    extensions: ['.ps1', '.psm1', '.psd1'],
    scan: makeRuleScanner('hash', [
      { patternName: 'ps_env_var', regex: /\$env:([A-Za-z_][A-Za-z0-9_]*)\b/gi },
      { patternName: 'ps_get_env', regex: /\[(?:System\.)?Environment\]::GetEnvironmentVariable\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/gi },
    ]),
  },
  {
    id: 'batch',
    name: 'Windows Batch',
    category: 'shell',
    extensions: ['.bat', '.cmd'],
    scan: makeRuleScanner('batch', [
      { patternName: 'batch_env_var', regex: /%([A-Z][A-Z0-9_]{2,})%/g, filter: shellFilter },
    ]),
  },
  {
    id: 'nushell',
    name: 'Nushell',
    category: 'shell',
    extensions: ['.nu'],
    scan: makeRuleScanner('hash', [
      { patternName: 'nu_env_opt', regex: /\$env\.([A-Za-z_][A-Za-z0-9_]*)\?/g, isOptional: true },
      { patternName: 'nu_env', regex: /\$env\.([A-Za-z_][A-Za-z0-9_]*)\b/g },
    ]),
  },
  {
    id: 'lua',
    name: 'Lua',
    category: 'scripting',
    extensions: ['.lua'],
    scan: makeRuleScanner('lua', [
      { patternName: 'lua_os_getenv', regex: /\bos\.getenv\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/g },
      { patternName: 'lua_os_getenv_dyn', regex: /\bos\.getenv\s*\(\s*([^'"\s)][^)]*)\)/g, isDynamic: true },
    ]),
  },
  {
    id: 'tcl',
    name: 'Tcl',
    category: 'scripting',
    extensions: ['.tcl'],
    scan: makeRuleScanner('hash', [
      { patternName: 'tcl_env', regex: /\$env\(([A-Za-z_][A-Za-z0-9_.-]*)\)/g },
    ]),
  },
  {
    id: 'awk',
    name: 'AWK',
    category: 'scripting',
    extensions: ['.awk'],
    scan: makeRuleScanner('hash', [
      { patternName: 'awk_environ', regex: /\bENVIRON\s*\[\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]/g },
    ]),
  },
  {
    id: 'rlang',
    name: 'R',
    category: 'data',
    extensions: ['.R', '.r', '.Rmd'],
    scan: makeRuleScanner('hash', [
      { patternName: 'r_sys_getenv', regex: /\bSys\.getenv\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"](?:\s*,\s*(?:unset\s*=\s*)?([^)]+))?\s*\)/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'julia',
    name: 'Julia',
    category: 'data',
    extensions: ['.jl'],
    scan: makeRuleScanner('hash', [
      { patternName: 'julia_env_get', regex: /\bget\s*\(\s*ENV\s*,\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*,\s*([^)]+)\)/g, fallbackGroup: 2 },
      { patternName: 'julia_env_sub', regex: /\bENV\s*\[\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]/g },
    ]),
  },
  {
    id: 'matlab',
    name: 'MATLAB / Octave',
    category: 'data',
    extensions: ['.mat.m', '.oct', '.mlx'],
    scan: makeRuleScanner('percent', [
      { patternName: 'matlab_getenv', regex: /\bgetenv\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/g },
    ]),
  },
  {
    id: 'sas',
    name: 'SAS',
    category: 'data',
    extensions: ['.sas'],
    scan: makeRuleScanner('c', [
      { patternName: 'sas_sysget', regex: /%sysget\s*\(\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*\)/gi },
      { patternName: 'sas_sysget_fn', regex: /\bsysget\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/gi },
    ]),
  },
  {
    id: 'stata',
    name: 'Stata',
    category: 'data',
    extensions: ['.do', '.ado'],
    scan: makeRuleScanner('c', [
      { patternName: 'stata_env', regex: /\benv\s+([A-Za-z_][A-Za-z0-9_]*)\b/g },
    ]),
  },
  {
    id: 'sql',
    name: 'SQL / dbt',
    category: 'data',
    extensions: ['.sql'],
    scan: makeRuleScanner('sql', [
      { patternName: 'dbt_env_var', regex: /\benv_var\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"](?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'nix',
    name: 'Nix',
    category: 'devops',
    extensions: ['.nix'],
    scan: makeRuleScanner('hash', [
      { patternName: 'nix_getenv', regex: /\bbuiltins\.getEnv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"/g },
    ]),
  },
  {
    id: 'starlark',
    name: 'Starlark / Bazel',
    category: 'build',
    extensions: ['.bzl', '.star'],
    filenames: ['BUILD', 'BUILD.bazel', 'WORKSPACE', 'MODULE.bazel'],
    scan: makeRuleScanner('hash', [
      { patternName: 'bazel_os_environ', regex: /\b(?:repository_ctx|ctx)\.os\.environ(?:\.get)?\s*[\[(]\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"](?:\s*,\s*([^)\]]+))?\s*[\])]/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'vimscript',
    name: 'Vimscript',
    category: 'scripting',
    extensions: ['.vim'],
    scan: makeRuleScanner('none', [
      { patternName: 'vim_getenv', regex: /\bgetenv\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/g },
      { patternName: 'vim_env_var', regex: /\$([A-Z][A-Z0-9_]{2,})\b/g, filter: shellFilter },
    ]),
  },
  {
    id: 'elisp',
    name: 'Emacs Lisp',
    category: 'scripting',
    extensions: ['.el'],
    scan: makeRuleScanner('lisp', [
      { patternName: 'elisp_getenv', regex: /\(\s*getenv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'autohotkey',
    name: 'AutoHotkey',
    category: 'scripting',
    extensions: ['.ahk'],
    scan: makeRuleScanner('lisp', [
      { patternName: 'ahk_envget', regex: /\bEnvGet\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/gi },
    ]),
  },
  {
    id: 'applescript',
    name: 'AppleScript',
    category: 'scripting',
    extensions: ['.applescript', '.scpt'],
    scan: makeRuleScanner('sql', [
      { patternName: 'applescript_env', regex: /\bsystem\s+attribute\s+"([A-Za-z_][A-Za-z0-9_.-]*)"/gi },
    ]),
  },
  {
    id: 'gdscript',
    name: 'Godot GDScript',
    category: 'game',
    extensions: ['.gd'],
    scan: makeRuleScanner('hash', [
      { patternName: 'gdscript_getenv', regex: /\bOS\.get_environment\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/g },
    ]),
  },
  {
    id: 'solidity',
    name: 'Solidity / Foundry',
    category: 'web3',
    extensions: ['.sol'],
    scan: makeRuleScanner('c', [
      { patternName: 'foundry_env_str', regex: /\bvm\.envOr\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*,\s*([^)]+)\)/g, fallbackGroup: 2 },
      { patternName: 'foundry_env', regex: /\bvm\.env(?:String|Uint|Int|Bool|Address|Bytes32|Bytes)\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'prolog',
    name: 'Prolog',
    category: 'logic',
    extensions: ['.pro', '.plg'],
    scan: makeRuleScanner('percent', [
      { patternName: 'prolog_getenv', regex: /\bgetenv\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]/g },
    ]),
  },
  {
    id: 'janet',
    name: 'Janet',
    category: 'scripting',
    extensions: ['.janet'],
    scan: makeRuleScanner('hash', [
      { patternName: 'janet_getenv', regex: /\(\s*os\/getenv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s+([^)]+))?\s*\)/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'haxe',
    name: 'Haxe',
    category: 'game',
    extensions: ['.hx'],
    scan: makeRuleScanner('c', [
      { patternName: 'haxe_getenv', regex: /\bSys\.getEnv\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/g },
    ]),
  },
];
