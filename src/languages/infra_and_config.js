import { stripComments } from '../comments.js';
import { runRegexRules } from './helpers.js';

function makeRuleScanner(commentStyle, rules) {
  return ({ content, file, language }) => {
    const code = stripComments(content, commentStyle);
    const rawLines = content.replace(/\r\n/g, '\n').split('\n');
    return runRegexRules({ code, rawLines, file, language, rules });
  };
}

const ENV_PLACEHOLDER_RULES = [
  { patternName: 'placeholder_required', regex: /\$\{([A-Z][A-Z0-9_]{1,}):\?([^}]*)\}/g, isGuard: true },
  { patternName: 'placeholder_default', regex: /\$\{([A-Z][A-Z0-9_]{1,})(?::-|-)([^}]*)\}/g, fallbackGroup: 2 },
  { patternName: 'placeholder_var', regex: /\$\{([A-Z][A-Z0-9_]{1,})\}/g },
];

export const INFRA_AND_CONFIG_LANGUAGES = [
  {
    id: 'dockerfile',
    name: 'Dockerfile',
    category: 'containers',
    filenames: ['Dockerfile', 'Containerfile'],
    filenamePatterns: [/^Dockerfile\./i, /\.dockerfile$/i],
    scan: makeRuleScanner('hash', [
      { patternName: 'docker_arg_default', regex: /^\s*ARG\s+([A-Z][A-Z0-9_]*)\s*=\s*(\S+)/gm, fallbackGroup: 2 },
      { patternName: 'docker_arg', regex: /^\s*ARG\s+([A-Z][A-Z0-9_]*)\s*$/gm },
      { patternName: 'docker_env_default', regex: /^\s*ENV\s+([A-Z][A-Z0-9_]*)\s*=\s*(\S+)/gm, fallbackGroup: 2 },
      { patternName: 'docker_env', regex: /^\s*ENV\s+([A-Z][A-Z0-9_]*)\s+([^\s#]+)/gm, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'docker-compose',
    name: 'Docker Compose',
    category: 'containers',
    filenames: ['docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml'],
    filenamePatterns: [/^docker-compose\.[^.]+\.ya?ml$/i],
    scan: makeRuleScanner('hash', [
      ...ENV_PLACEHOLDER_RULES,
      { patternName: 'compose_env_passthrough', regex: /^\s*-\s+([A-Z][A-Z0-9_]{2,})\s*$/gm },
    ]),
  },
  {
    id: 'kubernetes',
    name: 'Kubernetes Manifest',
    category: 'containers',
    pathPatterns: [/(?:^|\/)(?:k8s|kubernetes|manifests|deploy)\/.*\.ya?ml$/i],
    contentHint: /\bapiVersion:\s*(?:apps\/v1|v1|batch\/v1|networking\.k8s\.io)/,
    scan: makeRuleScanner('hash', [
      { patternName: 'k8s_env_name', regex: /^\s*-\s*name:\s*([A-Z][A-Z0-9_]{2,})\s*$/gm },
      ...ENV_PLACEHOLDER_RULES,
    ]),
  },
  {
    id: 'helm',
    name: 'Helm Chart Template',
    category: 'containers',
    extensions: ['.tpl'],
    pathPatterns: [/(?:^|\/)charts?\/.*\/templates\/.*\.ya?ml$/i],
    scan: makeRuleScanner('hash', [
      { patternName: 'helm_env_name', regex: /^\s*-\s*name:\s*([A-Z][A-Z0-9_]{2,})\s*$/gm },
      ...ENV_PLACEHOLDER_RULES,
    ]),
  },
  {
    id: 'github-actions',
    name: 'GitHub Actions',
    category: 'ci',
    pathPatterns: [/(?:^|\/)\.github\/workflows\/.*\.ya?ml$/i],
    scan: makeRuleScanner('hash', [
      { patternName: 'gha_secret', regex: /\$\{\{\s*secrets\.([A-Z][A-Z0-9_]*)\s*\}\}/g, isGuard: true },
      { patternName: 'gha_env', regex: /\$\{\{\s*(?:env|vars)\.([A-Z][A-Z0-9_]*)\s*\}\}/g },
      ...ENV_PLACEHOLDER_RULES,
    ]),
  },
  {
    id: 'gitlab-ci',
    name: 'GitLab CI',
    category: 'ci',
    filenames: ['.gitlab-ci.yml'],
    scan: makeRuleScanner('hash', [
      ...ENV_PLACEHOLDER_RULES,
      { patternName: 'gitlab_var', regex: /\$([A-Z][A-Z0-9_]{2,})\b/g, filter: (n) => !n.startsWith('CI_') },
    ]),
  },
  {
    id: 'circleci',
    name: 'CircleCI',
    category: 'ci',
    pathPatterns: [/(?:^|\/)\.circleci\/config\.yml$/i],
    scan: makeRuleScanner('hash', [
      ...ENV_PLACEHOLDER_RULES,
      { patternName: 'circleci_var', regex: /\$([A-Z][A-Z0-9_]{2,})\b/g },
    ]),
  },
  {
    id: 'travis-ci',
    name: 'Travis CI',
    category: 'ci',
    filenames: ['.travis.yml'],
    scan: makeRuleScanner('hash', [
      ...ENV_PLACEHOLDER_RULES,
      { patternName: 'travis_var', regex: /\$([A-Z][A-Z0-9_]{2,})\b/g },
    ]),
  },
  {
    id: 'azure-pipelines',
    name: 'Azure Pipelines',
    category: 'ci',
    filenames: ['azure-pipelines.yml', 'azure-pipelines.yaml'],
    scan: makeRuleScanner('hash', [
      { patternName: 'azure_var', regex: /\$\(([A-Z][A-Z0-9_]{2,})\)/g },
      ...ENV_PLACEHOLDER_RULES,
    ]),
  },
  {
    id: 'bitbucket-pipelines',
    name: 'Bitbucket Pipelines',
    category: 'ci',
    filenames: ['bitbucket-pipelines.yml'],
    scan: makeRuleScanner('hash', [
      ...ENV_PLACEHOLDER_RULES,
      { patternName: 'bitbucket_var', regex: /\$([A-Z][A-Z0-9_]{2,})\b/g },
    ]),
  },
  {
    id: 'jenkinsfile',
    name: 'Jenkinsfile',
    category: 'ci',
    filenames: ['Jenkinsfile'],
    filenamePatterns: [/^Jenkinsfile\./i],
    scan: makeRuleScanner('c', [
      { patternName: 'jenkins_env', regex: /\benv\.([A-Z][A-Z0-9_]{1,})\b/g },
      { patternName: 'jenkins_credentials', regex: /\bcredentials\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/g, isGuard: true },
    ]),
  },
  {
    id: 'buildkite',
    name: 'Buildkite',
    category: 'ci',
    pathPatterns: [/(?:^|\/)\.buildkite\/.*\.ya?ml$/i],
    scan: makeRuleScanner('hash', ENV_PLACEHOLDER_RULES),
  },
  {
    id: 'terraform',
    name: 'Terraform / OpenTofu',
    category: 'iac',
    extensions: ['.tf', '.tofu'],
    scan: makeRuleScanner('hash', [
      {
        patternName: 'terraform_variable',
        regex: /\bvariable\s+"([A-Za-z_][A-Za-z0-9_]*)"\s*\{/g,
        // Map Terraform variable to TF_VAR_name? Keep exact variable or TF_VAR_ prefix?
        // Actually in Terraform, env vars are TF_VAR_<name>, let's keep explicit env() or variable name clearly!
      },
    ]),
  },
  {
    id: 'terragrunt',
    name: 'Terragrunt',
    category: 'iac',
    filenames: ['terragrunt.hcl'],
    extensions: ['.hcl'],
    scan: makeRuleScanner('hash', [
      { patternName: 'terragrunt_getenv', regex: /\bget_env\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"(?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
      { patternName: 'hcl_env', regex: /\benv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'ansible',
    name: 'Ansible',
    category: 'iac',
    pathPatterns: [/(?:^|\/)(?:ansible|playbooks|roles)\/.*\.ya?ml$/i],
    contentHint: /\blookup\s*\(\s*['"]env['"]|\bansible_env\./,
    scan: makeRuleScanner('hash', [
      { patternName: 'ansible_lookup_env', regex: /\blookup\s*\(\s*['"]env['"]\s*,\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]/g },
      { patternName: 'ansible_env_fact', regex: /\bansible_env\.([A-Za-z_][A-Za-z0-9_]*)\b/g },
    ]),
  },
  {
    id: 'packer',
    name: 'HashiCorp Packer',
    category: 'iac',
    extensions: ['.pkr.hcl'],
    scan: makeRuleScanner('hash', [
      { patternName: 'packer_env', regex: /\benv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'vagrant',
    name: 'Vagrant',
    category: 'iac',
    filenames: ['Vagrantfile'],
    scan: makeRuleScanner('hash', [
      { patternName: 'vagrant_env_fetch', regex: /\bENV\.fetch\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"](?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
      { patternName: 'vagrant_env', regex: /\bENV\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\]/g },
    ]),
  },
  {
    id: 'puppet',
    name: 'Puppet',
    category: 'iac',
    extensions: ['.pp'],
    scan: makeRuleScanner('hash', [
      { patternName: 'puppet_env', regex: /\b(?:facts|env)\s*\[\s*['"]([A-Z][A-Z0-9_.-]*)['"]\s*\]/g },
    ]),
  },
  {
    id: 'makefile',
    name: 'Makefile',
    category: 'build',
    filenames: ['Makefile', 'GNUmakefile'],
    extensions: ['.mk'],
    scan: makeRuleScanner('hash', [
      { patternName: 'make_default_assign', regex: /^([A-Z][A-Z0-9_]{2,})\s*\?=\s*(.+)$/gm, fallbackGroup: 2 },
      { patternName: 'make_ifndef', regex: /^\s*(?:ifndef|ifdef)\s+([A-Z][A-Z0-9_]{2,})\b/gm, isOptional: true },
    ]),
  },
  {
    id: 'cmake',
    name: 'CMake',
    category: 'build',
    filenames: ['CMakeLists.txt'],
    extensions: ['.cmake'],
    scan: makeRuleScanner('hash', [
      { patternName: 'cmake_env', regex: /\$ENV\{([A-Za-z_][A-Za-z0-9_.-]*)\}/g },
    ]),
  },
  {
    id: 'justfile',
    name: 'Justfile',
    category: 'build',
    filenames: ['Justfile', 'justfile'],
    scan: makeRuleScanner('hash', [
      { patternName: 'just_env_default', regex: /\benv_var_or_default\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*,\s*([^)]+)\)/g, fallbackGroup: 2 },
      { patternName: 'just_env', regex: /\benv_var\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"]\s*\)/g },
    ]),
  },
  {
    id: 'taskfile',
    name: 'Taskfile (go-task)',
    category: 'build',
    filenames: ['Taskfile.yml', 'Taskfile.yaml'],
    scan: makeRuleScanner('hash', [
      { patternName: 'taskfile_tmpl_env', regex: /\{\{\s*\.([A-Z][A-Z0-9_]{2,})\s*\}\}/g },
      ...ENV_PLACEHOLDER_RULES,
    ]),
  },
  {
    id: 'nginx',
    name: 'Nginx Config',
    category: 'server',
    filenames: ['nginx.conf'],
    filenamePatterns: [/\.nginx\.conf$/i, /nginx.*\.template$/i],
    scan: makeRuleScanner('hash', [
      { patternName: 'nginx_env_directive', regex: /^\s*env\s+([A-Z][A-Z0-9_]*)\s*;/gm },
      ...ENV_PLACEHOLDER_RULES,
    ]),
  },
  {
    id: 'caddy',
    name: 'Caddyfile',
    category: 'server',
    filenames: ['Caddyfile'],
    scan: makeRuleScanner('hash', [
      { patternName: 'caddy_env', regex: /\{\$([A-Z][A-Z0-9_]*)(?::([^}]*))?\}/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'haproxy',
    name: 'HAProxy Config',
    category: 'server',
    filenames: ['haproxy.cfg'],
    scan: makeRuleScanner('hash', [
      { patternName: 'haproxy_env', regex: /"\$\{([A-Z][A-Z0-9_]*)\}"/g },
    ]),
  },
  {
    id: 'systemd',
    name: 'systemd Unit',
    category: 'server',
    extensions: ['.service', '.timer'],
    scan: makeRuleScanner('hash', [
      { patternName: 'systemd_pass_env', regex: /^\s*PassEnvironment\s*=\s*([A-Z][A-Z0-9_]*)/gm },
      { patternName: 'systemd_env', regex: /^\s*Environment\s*=\s*"?([A-Z][A-Z0-9_]*)=([^"\n]*)"?/gm, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'supervisor',
    name: 'Supervisor Config',
    category: 'server',
    filenamePatterns: [/supervisord\.conf$/i],
    scan: makeRuleScanner('lisp', [
      { patternName: 'supervisor_env', regex: /%\(ENV_([A-Z][A-Z0-9_]*)\)s/g },
    ]),
  },
  {
    id: 'prisma',
    name: 'Prisma Schema',
    category: 'database',
    extensions: ['.prisma'],
    scan: makeRuleScanner('c', [
      { patternName: 'prisma_env', regex: /\benv\s*\(\s*"([A-Za-z_][A-Za-z0-9_.-]*)"\s*\)/g },
    ]),
  },
  {
    id: 'serverless',
    name: 'Serverless Framework',
    category: 'paas',
    filenames: ['serverless.yml', 'serverless.yaml'],
    scan: makeRuleScanner('hash', [
      { patternName: 'sls_env', regex: /\$\{env:([A-Za-z_][A-Za-z0-9_.-]*)(?:\s*,\s*([^}]+))?\}/g, fallbackGroup: 2 },
      ...ENV_PLACEHOLDER_RULES,
    ]),
  },
  {
    id: 'vercel',
    name: 'Vercel Config',
    category: 'paas',
    filenames: ['vercel.json'],
    scan: makeRuleScanner('none', [
      { patternName: 'vercel_secret_ref', regex: /"@([a-z0-9_-]+)"/g },
      ...ENV_PLACEHOLDER_RULES,
    ]),
  },
  {
    id: 'netlify',
    name: 'Netlify Config',
    category: 'paas',
    filenames: ['netlify.toml'],
    scan: makeRuleScanner('hash', ENV_PLACEHOLDER_RULES),
  },
  {
    id: 'flyio',
    name: 'Fly.io Config',
    category: 'paas',
    filenames: ['fly.toml'],
    scan: makeRuleScanner('hash', [
      ...ENV_PLACEHOLDER_RULES,
      { patternName: 'fly_env_key', regex: /^\s*([A-Z][A-Z0-9_]{2,})\s*=\s*"([^"]*)"/gm, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'wrangler',
    name: 'Cloudflare Wrangler',
    category: 'paas',
    filenames: ['wrangler.toml'],
    scan: makeRuleScanner('hash', [
      ...ENV_PLACEHOLDER_RULES,
      { patternName: 'wrangler_var', regex: /^\s*([A-Z][A-Z0-9_]{2,})\s*=\s*"([^"]*)"/gm, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'render',
    name: 'Render Blueprint',
    category: 'paas',
    filenames: ['render.yaml'],
    scan: makeRuleScanner('hash', [
      { patternName: 'render_env_key', regex: /^\s*-\s*key:\s*([A-Z][A-Z0-9_]{2,})\s*$/gm },
      ...ENV_PLACEHOLDER_RULES,
    ]),
  },
  {
    id: 'otel',
    name: 'OpenTelemetry Collector',
    category: 'observability',
    filenamePatterns: [/otel.*collector.*\.ya?ml$/i],
    scan: makeRuleScanner('hash', [
      { patternName: 'otel_env', regex: /\$\{env:([A-Z][A-Z0-9_]*)\}/g },
      ...ENV_PLACEHOLDER_RULES,
    ]),
  },
  {
    id: 'vector',
    name: 'Vector Observability',
    category: 'observability',
    filenames: ['vector.toml', 'vector.yaml'],
    scan: makeRuleScanner('hash', ENV_PLACEHOLDER_RULES),
  },
  {
    id: 'supabase',
    name: 'Supabase Config',
    category: 'paas',
    pathPatterns: [/(?:^|\/)supabase\/config\.toml$/i],
    scan: makeRuleScanner('hash', [
      { patternName: 'supabase_env', regex: /\benv\(([A-Z][A-Z0-9_]*)\)/g },
    ]),
  },
  {
    id: 'yaml-generic',
    name: 'YAML Environment Config',
    category: 'config',
    extensions: ['.yml', '.yaml'],
    scan: makeRuleScanner('hash', [
      { patternName: 'yaml_env_placeholder_req', regex: /\$\{([A-Z][A-Z0-9_]{2,}):\?([^}]*)\}/g, isGuard: true },
      { patternName: 'yaml_env_placeholder_def', regex: /\$\{([A-Z][A-Z0-9_]{2,})(?::-|:)([^}]*)\}/g, fallbackGroup: 2 },
      { patternName: 'yaml_env_placeholder', regex: /\$\{([A-Z][A-Z0-9_]{2,})\}/g },
      { patternName: 'yaml_env_prefix', regex: /\$\{env:([A-Z][A-Z0-9_]{2,})\}/g },
      { patternName: 'dbt_yaml_env_var', regex: /\benv_var\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]*)['"](?:\s*,\s*([^)]+))?\s*\)/g, fallbackGroup: 2 },
    ]),
  },
  {
    id: 'toml-generic',
    name: 'TOML Environment Config',
    category: 'config',
    extensions: ['.toml'],
    scan: makeRuleScanner('hash', [
      ...ENV_PLACEHOLDER_RULES,
      { patternName: 'toml_env_fn', regex: /\benv\s*\(\s*["']?([A-Z][A-Z0-9_]{2,})["']?\s*\)/g },
    ]),
  },
  {
    id: 'npmrc',
    name: 'npmrc / Registry Config',
    category: 'config',
    filenames: ['.npmrc', '.yarnrc.yml'],
    scan: makeRuleScanner('hash', ENV_PLACEHOLDER_RULES),
  },
];
