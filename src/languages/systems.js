import { stripComments } from '../comments.js';
import { runRegexRules } from './helpers.js';

function makeRuleScanner(commentStyle, rules) {
  return ({ content, file, language }) => {
    const code = stripComments(content, commentStyle);
    const rawLines = content.replace(/\r\n/g, '\n').split('\n');
    return runRegexRules({ code, rawLines, file, language, rules });
  };
}

export const SYSTEMS_LANGUAGES = [
  {
    id: 'go',
    name: 'Go',
    category: 'systems',
    extensions: ['.go'],
    scan: makeRuleScanner('c', [
      { patternName: 'go_os_getenv', regex: /\bos\.Getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
      { patternName: 'go_os_lookupenv', regex: /\bos\.LookupEnv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g, isOptional: true },
      { patternName: 'go_os_getenv_dyn', regex: /\bos\.(?:Getenv|LookupEnv)\s*\(\s*([^"\s)][^)]*)\)/g, isDynamic: true },
      { patternName: 'go_viper_get', regex: /\bviper\.Get(?:String|Int|Bool|Float64|Duration|StringSlice)?\s*\(\s*"([A-Z][A-Z0-9_.-]*)"\s*\)/g, isOptional: true },
      { patternName: 'go_env_tag_required', regex: /`[^`]*\b(?:env|envconfig):"([A-Za-z_][A-Za-z0-9_.-]*)(?:,[^"]*required[^"]*)"[^`]*`/g, isGuard: true },
      { patternName: 'go_env_tag_default', regex: /`[^`]*\b(?:env|envconfig):"([A-Za-z_][A-Za-z0-9_.-]*)"[^`]*\b(?:envDefault|default):"([^"]*)"[^`]*`/g, fallbackGroup: 2 },
      { patternName: 'go_env_tag', regex: /`[^`]*\b(?:env|envconfig):"([A-Za-z_][A-Za-z0-9_.-]*)"[^`]*`/g },
    ]),
  },
  {
    id: 'rust',
    name: 'Rust',
    category: 'systems',
    extensions: ['.rs'],
    scan: makeRuleScanner('c', [
      { patternName: 'rust_env_macro', regex: /\benv!\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g, isGuard: true },
      { patternName: 'rust_option_env_macro', regex: /\boption_env!\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g, isOptional: true },
      { patternName: 'rust_std_env_var', regex: /\b(?:std::)?env::var(?:_os)?\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
      { patternName: 'rust_std_env_dyn', regex: /\b(?:std::)?env::var(?:_os)?\s*\(\s*([^"\s)][^)]*)\)/g, isDynamic: true },
      { patternName: 'rust_clap_env', regex: /\benv\s*=\s*"([A-Z][A-Z0-9_.-]*)"/g, isOptional: true },
    ]),
  },
  {
    id: 'c',
    name: 'C',
    category: 'systems',
    extensions: ['.c', '.h'],
    scan: makeRuleScanner('c', [
      { patternName: 'c_getenv', regex: /\b(?:secure_getenv|getenv)\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
      { patternName: 'c_getenv_dyn', regex: /\b(?:secure_getenv|getenv)\s*\(\s*([^"\s)][^)]*)\)/g, isDynamic: true },
    ]),
  },
  {
    id: 'cpp',
    name: 'C++',
    category: 'systems',
    extensions: ['.cpp', '.cc', '.cxx', '.hpp', '.hh', '.hxx'],
    scan: makeRuleScanner('c', [
      { patternName: 'cpp_getenv', regex: /\b(?:std::getenv|secure_getenv|getenv|qEnvironmentVariable|qgetenv)\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
      { patternName: 'cpp_getenv_dyn', regex: /\b(?:std::getenv|getenv)\s*\(\s*([^"\s)][^)]*)\)/g, isDynamic: true },
    ]),
  },
  {
    id: 'csharp',
    name: 'C#',
    category: 'systems',
    extensions: ['.cs'],
    scan: makeRuleScanner('c', [
      { patternName: 'csharp_env_get', regex: /\bEnvironment\.GetEnvironmentVariable\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"/g },
      { patternName: 'csharp_env_dyn', regex: /\bEnvironment\.GetEnvironmentVariable\s*\(\s*([^"\s)][^,)]*)/g, isDynamic: true },
      { patternName: 'csharp_configuration', regex: /\b(?:_?config(?:uration)?|Configuration)\s*\[\s*"([A-Za-z_][A-Za-z0-9_:.-]*)"\s*\]/g },
      { patternName: 'csharp_get_value', regex: /\bGetValue\s*<[^>]+>\s*\(\s*"([A-Za-z_][A-Za-z0-9_:.-]*)"(?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
      { patternName: 'csharp_conn_string', regex: /\bGetConnectionString\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'fsharp',
    name: 'F#',
    category: 'systems',
    extensions: ['.fs', '.fsx', '.fsi'],
    scan: makeRuleScanner('c', [
      { patternName: 'fsharp_env_get', regex: /\bEnvironment\.GetEnvironmentVariable\s*\(?\s*"([A-Za-z_][A-Za-z0-9_.-]*)"/g },
    ]),
  },
  {
    id: 'vbnet',
    name: 'VB.NET',
    category: 'systems',
    extensions: ['.vb'],
    scan: makeRuleScanner('vb', [
      { patternName: 'vb_env_get', regex: /\b(?:Environment\.GetEnvironmentVariable|Environ)\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/gi },
    ]),
  },
  {
    id: 'swift',
    name: 'Swift',
    category: 'mobile',
    extensions: ['.swift'],
    scan: makeRuleScanner('c', [
      { patternName: 'swift_processinfo', regex: /\bProcessInfo\.processInfo\.environment\s*\[\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]/g },
      { patternName: 'swift_getenv', regex: /\bgetenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'objc',
    name: 'Objective-C',
    category: 'mobile',
    extensions: ['.m', '.mm'],
    scan: makeRuleScanner('c', [
      { patternName: 'objc_processinfo', regex: /\benvironment\s*\[\s*@"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]/g },
      { patternName: 'objc_getenv', regex: /\bgetenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'zig',
    name: 'Zig',
    category: 'systems',
    extensions: ['.zig'],
    scan: makeRuleScanner('c', [
      { patternName: 'zig_getenv', regex: /\b(?:std\.process\.getEnvVarOwned|std\.posix\.getenv|std\.os\.getenv)\s*\([^")]*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'nim',
    name: 'Nim',
    category: 'systems',
    extensions: ['.nim', '.nims'],
    scan: makeRuleScanner('hash', [
      { patternName: 'nim_getenv', regex: /\b(?:os\.)?getEnv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'dlang',
    name: 'D',
    category: 'systems',
    extensions: ['.d'],
    scan: makeRuleScanner('c', [
      { patternName: 'd_env_get', regex: /\benvironment\.get\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
      { patternName: 'd_env_sub', regex: /\benvironment\s*\[\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]/g },
    ]),
  },
  {
    id: 'vlang',
    name: 'V',
    category: 'systems',
    extensions: ['.v'],
    scan: makeRuleScanner('c', [
      { patternName: 'v_getenv', regex: /\bos\.getenv_opt\s*\(\s*'([A-Za-z_][A-Za-z0-9_.-]*)'\s*\)/g, isOptional: true },
      { patternName: 'v_getenv', regex: /\bos\.getenv\s*\(\s*'([A-Za-z_][A-Za-z0-9_.-]*)'\s*\)/g },
    ]),
  },
  {
    id: 'odin',
    name: 'Odin',
    category: 'systems',
    extensions: ['.odin'],
    scan: makeRuleScanner('c', [
      { patternName: 'odin_getenv', regex: /\bos\.get_env\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"/g },
    ]),
  },
  {
    id: 'crystal',
    name: 'Crystal',
    category: 'systems',
    extensions: ['.cr'],
    scan: makeRuleScanner('hash', [
      { patternName: 'crystal_env_sub', regex: /\bENV\s*\[\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]/g },
      { patternName: 'crystal_env_opt', regex: /\bENV\s*\[\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\]\?/g, isOptional: true },
      { patternName: 'crystal_env_fetch', regex: /\bENV\.fetch\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'ada',
    name: 'Ada',
    category: 'systems',
    extensions: ['.adb', '.ads'],
    scan: makeRuleScanner('sql', [
      { patternName: 'ada_env_value', regex: /\b(?:Ada\.)?Environment_Variables\.Value\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)/gi, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'fortran',
    name: 'Fortran',
    category: 'systems',
    extensions: ['.f90', '.f95', '.f03', '.f08', '.f', '.for'],
    scan: makeRuleScanner('fortran', [
      { patternName: 'fortran_getenv', regex: /\b(?:get_environment_variable|getenv)\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]/gi },
    ]),
  },
  {
    id: 'cobol',
    name: 'COBOL',
    category: 'systems',
    extensions: ['.cob', '.cbl', '.cpy'],
    scan: makeRuleScanner('none', [
      { patternName: 'cobol_accept_env', regex: /\bACCEPT\s+\S+\s+FROM\s+ENVIRONMENT\s+['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]/gi },
    ]),
  },
  {
    id: 'pascal',
    name: 'Pascal / Delphi',
    category: 'systems',
    extensions: ['.pas', '.pp', '.dpr'],
    scan: makeRuleScanner('c', [
      { patternName: 'pascal_getenv', regex: /\bGetEnvironmentVariable\s*\(\s*'([A-Za-z_][A-Za-z0-9_.-]*)'\s*\)/gi },
    ]),
  },
  {
    id: 'hare',
    name: 'Hare',
    category: 'systems',
    extensions: ['.ha'],
    scan: makeRuleScanner('c', [
      { patternName: 'hare_getenv', regex: /\bos::getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'vala',
    name: 'Vala',
    category: 'systems',
    extensions: ['.vala'],
    scan: makeRuleScanner('c', [
      { patternName: 'vala_getenv', regex: /\bEnvironment\.get_variable\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'chapel',
    name: 'Chapel',
    category: 'systems',
    extensions: ['.chpl'],
    scan: makeRuleScanner('c', [
      { patternName: 'chapel_getenv', regex: /\bgetenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'cuda',
    name: 'CUDA',
    category: 'systems',
    extensions: ['.cu', '.cuh'],
    scan: makeRuleScanner('c', [
      { patternName: 'cuda_getenv', regex: /\b(?:std::)?getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'carbon',
    name: 'Carbon',
    category: 'systems',
    extensions: ['.carbon'],
    scan: makeRuleScanner('c', [
      { patternName: 'carbon_getenv', regex: /\b(?:Os\.)?GetEnv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'systemverilog',
    name: 'Verilog / SystemVerilog',
    category: 'hardware',
    extensions: ['.sv', '.svh'],
    scan: makeRuleScanner('c', [
      { patternName: 'sv_plusargs', regex: /\$value\$plusargs\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)=/g },
    ]),
  },
];
