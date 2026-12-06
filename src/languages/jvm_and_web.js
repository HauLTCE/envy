import { stripComments } from '../comments.js';
import { runRegexRules } from './helpers.js';

function makeRuleScanner(commentStyle, rules) {
  return ({ content, file, language }) => {
    const code = stripComments(content, commentStyle);
    const rawLines = content.replace(/\r\n/g, '\n').split('\n');
    return runRegexRules({ code, rawLines, file, language, rules });
  };
}

export const JVM_AND_WEB_LANGUAGES = [
  {
    id: 'java',
    name: 'Java',
    category: 'jvm',
    extensions: ['.java'],
    scan: makeRuleScanner('c', [
      { patternName: 'java_system_getenv', regex: /\bSystem\.getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
      { patternName: 'java_system_getenv_dyn', regex: /\bSystem\.getenv\s*\(\s*([^"\s)][^)]*)\)/g, isDynamic: true },
      { patternName: 'spring_value', regex: /@Value\s*\(\s*"\$\{([A-Za-z_][A-Za-z0-9_.-]*)(?::([^}]*))?\}"\s*\)/g, fallbackGroup: 2 },
      { patternName: 'quarkus_config', regex: /@ConfigProperty\s*\([^)]*name\s*=\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:[^)]*defaultValue\s*=\s*"([^"]*)")?/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'spring',
    name: 'Spring Boot Properties',
    category: 'framework',
    filenames: ['application.properties', 'bootstrap.properties'],
    scan: makeRuleScanner('hash', [
      { patternName: 'spring_placeholder', regex: /\$\{([A-Z][A-Z0-9_.-]*)(?::([^}]*))?\}/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'kotlin',
    name: 'Kotlin',
    category: 'jvm',
    extensions: ['.kt', '.kts'],
    scan: makeRuleScanner('c', [
      { patternName: 'kotlin_system_getenv', regex: /\bSystem\.getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
      { patternName: 'kotlin_system_getenv_dyn', regex: /\bSystem\.getenv\s*\(\s*([^"\s)][^)]*)\)/g, isDynamic: true },
      { patternName: 'kotlin_spring_value', regex: /@Value\s*\(\s*"\$\{([A-Za-z_][A-Za-z0-9_.-]*)(?::([^}]*))?\}"\s*\)/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'scala',
    name: 'Scala',
    category: 'jvm',
    extensions: ['.scala', '.sc'],
    scan: makeRuleScanner('c', [
      { patternName: 'scala_sys_env_get', regex: /\bsys\.env\.get(?:OrElse)?\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)/g, isOptional: true, fallbackGroup: 2 },
      { patternName: 'scala_sys_env', regex: /\bsys\.env\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
      { patternName: 'scala_system_getenv', regex: /\bSystem\.getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'groovy',
    name: 'Groovy',
    category: 'jvm',
    extensions: ['.groovy', '.gradle'],
    scan: makeRuleScanner('c', [
      { patternName: 'groovy_getenv', regex: /\bSystem\.getenv\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/g },
      { patternName: 'groovy_env_prop', regex: /\benv\.([A-Z][A-Z0-9_]{1,})\b/g },
    ]),
  },
  {
    id: 'clojure',
    name: 'Clojure',
    category: 'jvm',
    extensions: ['.clj', '.cljs', '.cljc', '.edn'],
    scan: makeRuleScanner('lisp', [
      { patternName: 'clojure_getenv', regex: /\(\s*System\/getenv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'php',
    name: 'PHP',
    category: 'web',
    extensions: ['.php', '.phtml'],
    scan: makeRuleScanner('c_hash', [
      { patternName: 'php_getenv', regex: /\bgetenv\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/g },
      { patternName: 'php_getenv_dyn', regex: /\bgetenv\s*\(\s*(\$[A-Za-z_]\w*)\s*\)/g, isDynamic: true },
      { patternName: 'php_superglobal_env', regex: /\$_(?:ENV|SERVER)\s*\[\s*['"]([A-Z][A-Z0-9_.-]*)['"]\s*\]/g },
      { patternName: 'laravel_env', regex: /\benv\s*\(\s*['"]([A-Z][A-Z0-9_.-]*)['"](?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'hack',
    name: 'Hack',
    category: 'web',
    extensions: ['.hack', '.hh'],
    scan: makeRuleScanner('c', [
      { patternName: 'hack_getenv', regex: /\bgetenv\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/g },
    ]),
  },
  {
    id: 'ruby',
    name: 'Ruby',
    category: 'backend',
    extensions: ['.rb', '.rake', '.ru'],
    filenames: ['Rakefile', 'Gemfile', 'Capfile'],
    scan: makeRuleScanner('hash', [
      { patternName: 'ruby_env_fetch', regex: /\bENV\.fetch\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"](?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
      { patternName: 'ruby_env_sub', regex: /\bENV\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\]/g },
      { patternName: 'ruby_env_dyn', regex: /\bENV\s*\[\s*([^'"\s\]][^\]]*)\]/g, isDynamic: true },
    ]),
  },
  {
    id: 'erb',
    name: 'Ruby ERB',
    category: 'web',
    extensions: ['.erb'],
    scan: makeRuleScanner('xml', [
      { patternName: 'erb_env_fetch', regex: /\bENV\.fetch\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"](?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
      { patternName: 'erb_env_sub', regex: /\bENV\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\]/g },
    ]),
  },
  {
    id: 'perl',
    name: 'Perl',
    category: 'scripting',
    extensions: ['.pl', '.pm', '.t'],
    scan: makeRuleScanner('hash', [
      { patternName: 'perl_env', regex: /\$ENV\s*\{\s*['"]?([A-Za-z_][A-Za-z0-9_.-]*)['"]?\s*\}/g },
    ]),
  },
  {
    id: 'raku',
    name: 'Raku',
    category: 'scripting',
    extensions: ['.raku', '.rakumod', '.p6'],
    scan: makeRuleScanner('hash', [
      { patternName: 'raku_env', regex: /%\*ENV<([A-Za-z_][A-Za-z0-9_.-]*)>/g },
      { patternName: 'raku_env_sub', regex: /%\*ENV\s*\{\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\}/g },
    ]),
  },
  {
    id: 'dart',
    name: 'Dart / Flutter',
    category: 'mobile',
    extensions: ['.dart'],
    scan: makeRuleScanner('c', [
      { patternName: 'dart_platform_env', regex: /\bPlatform\.environment\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\]/g },
      { patternName: 'dart_from_env_str', regex: /\bString\.fromEnvironment\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"](?:[^)]*defaultValue\s*:\s*([^,)]+))?/g, fallbackGroup: 2, typeHint: 'string' },
      { patternName: 'dart_from_env_int', regex: /\bint\.fromEnvironment\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"](?:[^)]*defaultValue\s*:\s*([^,)]+))?/g, fallbackGroup: 2, typeHint: 'number' },
      { patternName: 'dart_from_env_bool', regex: /\bbool\.fromEnvironment\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"](?:[^)]*defaultValue\s*:\s*([^,)]+))?/g, fallbackGroup: 2, typeHint: 'boolean' },
    ]),
  },
  {
    id: 'elixir',
    name: 'Elixir',
    category: 'functional',
    extensions: ['.ex', '.exs'],
    scan: makeRuleScanner('hash', [
      { patternName: 'elixir_fetch_env_bang', regex: /\bSystem\.fetch_env!\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g, isGuard: true },
      { patternName: 'elixir_fetch_env', regex: /\bSystem\.fetch_env\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g, isOptional: true },
      { patternName: 'elixir_get_env', regex: /\bSystem\.get_env\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'erlang',
    name: 'Erlang',
    category: 'functional',
    extensions: ['.erl', '.hrl'],
    scan: makeRuleScanner('percent', [
      { patternName: 'erlang_os_getenv', regex: /\bos:getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'gleam',
    name: 'Gleam',
    category: 'functional',
    extensions: ['.gleam'],
    scan: makeRuleScanner('c', [
      { patternName: 'gleam_envoy_get', regex: /\b(?:envoy|os)\.get(?:_env)?\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'haskell',
    name: 'Haskell',
    category: 'functional',
    extensions: ['.hs', '.lhs'],
    scan: makeRuleScanner('sql', [
      { patternName: 'haskell_lookup_env', regex: /\blookupEnv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"/g, isOptional: true },
      { patternName: 'haskell_get_env', regex: /\bgetEnv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"/g },
    ]),
  },
  {
    id: 'ocaml',
    name: 'OCaml',
    category: 'functional',
    extensions: ['.ml', '.mli'],
    scan: makeRuleScanner('none', [
      { patternName: 'ocaml_getenv_opt', regex: /\bSys\.getenv_opt\s+"([A-Za-z_][A-Za-z0-9_.-]*)"/g, isOptional: true },
      { patternName: 'ocaml_getenv', regex: /\bSys\.getenv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"/g },
    ]),
  },
  {
    id: 'purescript',
    name: 'PureScript',
    category: 'functional',
    extensions: ['.purs'],
    scan: makeRuleScanner('sql', [
      { patternName: 'purescript_lookup_env', regex: /\b(?:Process\.)?lookupEnv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"/g, isOptional: true },
    ]),
  },
  {
    id: 'rescript',
    name: 'ReScript / ReasonML',
    category: 'functional',
    extensions: ['.res', '.resi', '.re'],
    scan: makeRuleScanner('c', [
      { patternName: 'rescript_env', regex: /\bprocess\.env\["([A-Za-z_][A-Za-z0-9_.-]*)"\]/g },
      { patternName: 'rescript_env_get', regex: /\bEnv\.get\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'racket',
    name: 'Racket',
    category: 'functional',
    extensions: ['.rkt'],
    scan: makeRuleScanner('lisp', [
      { patternName: 'racket_getenv', regex: /\(\s*getenv\s+"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'commonlisp',
    name: 'Common Lisp',
    category: 'functional',
    extensions: ['.lisp', '.lsp', '.cl'],
    scan: makeRuleScanner('lisp', [
      { patternName: 'cl_getenv', regex: /\(\s*(?:uiop:getenv|sb-ext:posix-getenv|osicat-posix:getenv|getenv)\s+"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/gi },
    ]),
  },
  {
    id: 'scheme',
    name: 'Scheme',
    category: 'functional',
    extensions: ['.scm', '.ss'],
    scan: makeRuleScanner('lisp', [
      { patternName: 'scheme_getenv', regex: /\(\s*(?:get-environment-variable|getenv)\s+"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'smalltalk',
    name: 'Smalltalk',
    category: 'functional',
    extensions: ['.st'],
    scan: makeRuleScanner('none', [
      { patternName: 'smalltalk_env', regex: /\bOSEnvironment\s+current\s+at:\s*'([A-Za-z_][A-Za-z0-9_.-]*)'/g },
    ]),
  },
  {
    id: 'ballerina',
    name: 'Ballerina',
    category: 'backend',
    extensions: ['.bal'],
    scan: makeRuleScanner('c', [
      { patternName: 'ballerina_getenv', regex: /\bos:getEnv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'coldfusion',
    name: 'ColdFusion (CFML)',
    category: 'enterprise',
    extensions: ['.cfm', '.cfc'],
    scan: makeRuleScanner('c', [
      { patternName: 'cfml_env', regex: /\bserver\.system\.environment\.([A-Za-z_][A-Za-z0-9_]*)\b/gi },
      { patternName: 'cfml_env_sub', regex: /\bserver\.system\.environment\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\]/gi },
    ]),
  },
  {
    id: 'abap',
    name: 'SAP ABAP',
    category: 'enterprise',
    extensions: ['.abap'],
    scan: makeRuleScanner('none', [
      { patternName: 'abap_getenv', regex: /\bGETENV\b[\s\S]{0,40}?'([A-Z][A-Z0-9_.-]*)'/gi },
    ]),
  },
  {
    id: 'apex',
    name: 'Salesforce Apex',
    category: 'enterprise',
    extensions: ['.cls', '.trigger'],
    scan: makeRuleScanner('c', [
      { patternName: 'apex_custom_setting', regex: /\bSystem\.Label\.([A-Za-z_][A-Za-z0-9_]*)\b/g },
    ]),
  },
];
