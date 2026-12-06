import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { listLanguages, scanProject } from '../src/index.js';

/**
 * 110+ distinct coding languages, runtimes, frameworks, and environments,
 * each verified with an idiomatic real-world fixture.
 */
const LANGUAGE_FIXTURES = [
  // --- Web / JS / TS Ecosystem (18) ---
  { id: 'javascript', file: 'app.js', code: 'const k = process.env.JS_API_KEY;\nconst p = process.env.JS_PORT || "3000";\n', expect: ['JS_API_KEY', 'JS_PORT'] },
  { id: 'typescript', file: 'app.ts', code: 'const url: string = process.env.TS_DB_URL!;\n', expect: ['TS_DB_URL'] },
  { id: 'jsx', file: 'App.jsx', code: 'export const C = () => <div>{process.env.REACT_APP_TITLE}</div>;\n', expect: ['REACT_APP_TITLE'] },
  { id: 'tsx', file: 'App.tsx', code: 'export const C = () => <div>{import.meta.env.VITE_APP_NAME}</div>;\n', expect: ['VITE_APP_NAME'] },
  { id: 'vue', file: 'App.vue', code: '<script setup>\nconst api = import.meta.env.VITE_VUE_API;\n</script>\n', expect: ['VITE_VUE_API'] },
  { id: 'svelte', file: 'page.svelte', code: "<script>\nimport { SVELTE_SECRET } from '$env/static/private';\n</script>\n", expect: ['SVELTE_SECRET'] },
  { id: 'astro', file: 'index.astro', code: '---\nconst cms = import.meta.env.ASTRO_CMS_URL;\n---\n', expect: ['ASTRO_CMS_URL'] },
  { id: 'nextjs', file: 'next.config.mjs', code: 'export default { env: { custom: process.env.NEXT_PUBLIC_SITE } };\n', expect: ['NEXT_PUBLIC_SITE'] },
  { id: 'vite', file: 'vite.config.ts', code: 'export default { base: process.env.VITE_BASE_PATH ?? "/" };\n', expect: ['VITE_BASE_PATH'] },
  { id: 'nuxt', file: 'nuxt.config.ts', code: 'export default { runtimeConfig: { secret: process.env.NUXT_SECRET } };\n', expect: ['NUXT_SECRET'] },
  { id: 'remix', file: 'remix.config.js', code: 'module.exports = { server: process.env.REMIX_SERVER_MODE };\n', expect: ['REMIX_SERVER_MODE'] },
  { id: 'expo', file: 'app.config.ts', code: 'export default { extra: { api: process.env.EXPO_PUBLIC_API } };\n', expect: ['EXPO_PUBLIC_API'] },
  { id: 'deno', file: 'server.ts', code: 'const token = Deno.env.get("DENO_TOKEN");\n', expect: ['DENO_TOKEN'] },
  { id: 'bun', file: 'bun_app.ts', code: 'const key = Bun.env.BUN_SECRET_KEY;\n', expect: ['BUN_SECRET_KEY'] },
  { id: 'nestjs', file: 'svc.ts', code: 'const db = this.configService.getOrThrow("NEST_DB_URI");\n', expect: ['NEST_DB_URI'] },
  { id: 'convict', file: 'conf.js', code: "const c = convict({ key: { env: 'CONVICT_API_KEY', default: null } });\n", expect: ['CONVICT_API_KEY'] },
  { id: 'coffeescript', file: 'app.coffee', code: 'apiKey = process.env.COFFEE_API_KEY\n', expect: ['COFFEE_API_KEY'] },
  { id: 'livescript', file: 'app.ls', code: 'apiKey = process.env.LIVESCRIPT_KEY\n', expect: ['LIVESCRIPT_KEY'] },

  // --- Python Ecosystem (9) ---
  { id: 'python', file: 'app.py', code: 'import os\ndb = os.environ["PY_DATABASE_URL"]\nport = os.getenv("PY_PORT", "8000")\n', expect: ['PY_DATABASE_URL', 'PY_PORT'] },
  { id: 'pydantic', file: 'settings.py', code: 'class Settings(BaseSettings):\n    database_url: str\n    debug: bool = False\n', expect: ['DATABASE_URL', 'DEBUG'] },
  { id: 'django', file: 'manage.py', code: 'import os\nsecret = env("DJANGO_SECRET_KEY")\n', expect: ['DJANGO_SECRET_KEY'] },
  { id: 'decouple', file: 'decouple_cfg.py', code: 'from decouple import config\nkey = config("DECOUPLE_KEY")\n', expect: ['DECOUPLE_KEY'] },
  { id: 'cython', file: 'fast.pyx', code: 'import os\ncdef str v = os.environ["CYTHON_MODE"]\n', expect: ['CYTHON_MODE'] },
  { id: 'mojo', file: 'main.mojo', code: 'var v = getenv("MOJO_THREADS")\n', expect: ['MOJO_THREADS'] },
  { id: 'jupyter', file: 'train.ipynb', code: JSON.stringify({ cells: [{ cell_type: 'code', source: ['import os\n', 'key = os.environ["WANDB_API_KEY"]\n'] }] }), expect: ['WANDB_API_KEY'] },
  { id: 'fastapi', file: 'api.py', code: 'from fastapi import FastAPI\nimport os\napp = FastAPI()\nk = os.environ["FASTAPI_SECRET"]\n', expect: ['FASTAPI_SECRET'] },
  { id: 'flask', file: 'web.py', code: 'from flask import Flask\nimport os\napp = Flask(__name__)\nk = os.environ["FLASK_SECRET_KEY"]\n', expect: ['FLASK_SECRET_KEY'] },

  // --- Systems, Compiled, Native & Mobile (25) ---
  { id: 'go', file: 'main.go', code: 'package main\nfunc main() { _ = os.Getenv("GO_DSN"); _, _ = os.LookupEnv("GO_OPT") }\ntype C struct { Host string `env:"GO_HOST,required"` }\n', expect: ['GO_DSN', 'GO_OPT', 'GO_HOST'] },
  { id: 'rust', file: 'main.rs', code: 'fn main() { let a = env!("RUST_BUILD_ID"); let b = std::env::var("RUST_DB_URL").unwrap(); let c = option_env!("RUST_OPT"); }\n', expect: ['RUST_BUILD_ID', 'RUST_DB_URL', 'RUST_OPT'] },
  { id: 'c', file: 'main.c', code: '#include <stdlib.h>\nint main() { char *p = getenv("C_CONFIG_PATH"); return 0; }\n', expect: ['C_CONFIG_PATH'] },
  { id: 'cpp', file: 'main.cpp', code: '#include <cstdlib>\nint main() { auto v = std::getenv("CPP_THREAD_COUNT"); }\n', expect: ['CPP_THREAD_COUNT'] },
  { id: 'csharp', file: 'Program.cs', code: 'var a = Environment.GetEnvironmentVariable("DOTNET_API_KEY");\nvar b = Configuration["ConnectionStrings:Main"];\n', expect: ['DOTNET_API_KEY', 'ConnectionStrings:Main'] },
  { id: 'fsharp', file: 'Program.fs', code: 'let v = Environment.GetEnvironmentVariable("FSHARP_TOKEN")\n', expect: ['FSHARP_TOKEN'] },
  { id: 'vbnet', file: 'Program.vb', code: 'Dim v = Environment.GetEnvironmentVariable("VB_CONN_STR")\n', expect: ['VB_CONN_STR'] },
  { id: 'swift', file: 'App.swift', code: 'let key = ProcessInfo.processInfo.environment["SWIFT_API_KEY"]\n', expect: ['SWIFT_API_KEY'] },
  { id: 'objc', file: 'App.m', code: '@interface Foo\n@end\nNSString *v = NSProcessInfo.processInfo.environment[@"OBJC_ENDPOINT"];\n', expect: ['OBJC_ENDPOINT'] },
  { id: 'zig', file: 'main.zig', code: 'const v = std.posix.getenv("ZIG_LOG_LEVEL");\n', expect: ['ZIG_LOG_LEVEL'] },
  { id: 'nim', file: 'main.nim', code: 'import os\nlet v = getEnv("NIM_SECRET", "dev")\n', expect: ['NIM_SECRET'] },
  { id: 'dlang', file: 'app.d', code: 'import std.process;\nauto v = environment.get("DLANG_HOST");\n', expect: ['DLANG_HOST'] },
  { id: 'vlang', file: 'main.v', code: "import os\nfn main() { v := os.getenv('VLANG_KEY') }\n", expect: ['VLANG_KEY'] },
  { id: 'odin', file: 'main.odin', code: 'val := os.get_env("ODIN_ASSET_DIR")\n', expect: ['ODIN_ASSET_DIR'] },
  { id: 'crystal', file: 'app.cr', code: 'val = ENV["CRYSTAL_DB_URL"]\nopt = ENV.fetch("CRYSTAL_PORT", "8080")\n', expect: ['CRYSTAL_DB_URL', 'CRYSTAL_PORT'] },
  { id: 'ada', file: 'main.adb', code: 'Val := Ada.Environment_Variables.Value("ADA_MODE");\n', expect: ['ADA_MODE'] },
  { id: 'fortran', file: 'sim.f90', code: 'call get_environment_variable("FORTRAN_GRID_SIZE", val)\n', expect: ['FORTRAN_GRID_SIZE'] },
  { id: 'cobol', file: 'batch.cob', code: '       ACCEPT WS-KEY FROM ENVIRONMENT "COBOL_BATCH_KEY".\n', expect: ['COBOL_BATCH_KEY'] },
  { id: 'pascal', file: 'app.pas', code: "program Demo;\nbegin\n  S := GetEnvironmentVariable('PASCAL_DIR');\nend.\n", expect: ['PASCAL_DIR'] },
  { id: 'hare', file: 'main.ha', code: 'const v = os::getenv("HARE_SOCKET");\n', expect: ['HARE_SOCKET'] },
  { id: 'vala', file: 'main.vala', code: 'var v = Environment.get_variable("VALA_THEME");\n', expect: ['VALA_THEME'] },
  { id: 'chapel', file: 'main.chpl', code: 'var v = getenv("CHAPEL_NODES");\n', expect: ['CHAPEL_NODES'] },
  { id: 'cuda', file: 'kernel.cu', code: 'const char* d = std::getenv("CUDA_DEVICE_ID");\n', expect: ['CUDA_DEVICE_ID'] },
  { id: 'carbon', file: 'main.carbon', code: 'var v: String = Os.GetEnv("CARBON_TARGET");\n', expect: ['CARBON_TARGET'] },
  { id: 'systemverilog', file: 'tb.sv', code: 'initial if ($value$plusargs("SV_SEED=%d", seed)) $display(seed);\n', expect: ['SV_SEED'] },

  // --- JVM, Functional, Web Backend & Enterprise (28) ---
  { id: 'java', file: 'App.java', code: 'String k = System.getenv("JAVA_API_KEY");\n@Value("${SPRING_PORT:8080}") int p;\n', expect: ['JAVA_API_KEY', 'SPRING_PORT'] },
  { id: 'spring', file: 'application.properties', code: 'spring.datasource.url=${DB_JDBC_URL}\nserver.port=${SERVER_PORT:8080}\n', expect: ['DB_JDBC_URL', 'SERVER_PORT'] },
  { id: 'kotlin', file: 'App.kt', code: 'val k = System.getenv("KOTLIN_SECRET")\n', expect: ['KOTLIN_SECRET'] },
  { id: 'scala', file: 'App.scala', code: 'val k = sys.env("SCALA_DB_URL")\nval opt = sys.env.getOrElse("SCALA_ENV", "dev")\n', expect: ['SCALA_DB_URL', 'SCALA_ENV'] },
  { id: 'groovy', file: 'Build.groovy', code: 'def k = System.getenv("GROOVY_TOKEN")\n', expect: ['GROOVY_TOKEN'] },
  { id: 'clojure', file: 'core.clj', code: '(def k (System/getenv "CLOJURE_API_KEY"))\n', expect: ['CLOJURE_API_KEY'] },
  { id: 'php', file: 'index.php', code: "<?php\n$a = getenv('PHP_DB_PASS');\n$b = $_ENV['PHP_APP_KEY'];\n$c = env('LARAVEL_CACHE', 'redis');\n", expect: ['PHP_DB_PASS', 'PHP_APP_KEY', 'LARAVEL_CACHE'] },
  { id: 'hack', file: 'app.hh', code: "<?hh\n$v = getenv('HACK_SERVICE_KEY');\n", expect: ['HACK_SERVICE_KEY'] },
  { id: 'ruby', file: 'app.rb', code: 'db = ENV["RUBY_DATABASE_URL"]\nport = ENV.fetch("RUBY_PORT", "3000")\n', expect: ['RUBY_DATABASE_URL', 'RUBY_PORT'] },
  { id: 'erb', file: 'database.yml.erb', code: 'url: <%= ENV.fetch("RAILS_DB_URL") %>\n', expect: ['RAILS_DB_URL'] },
  { id: 'perl', file: 'script.pl', code: 'my $k = $ENV{"PERL_API_TOKEN"};\n', expect: ['PERL_API_TOKEN'] },
  { id: 'raku', file: 'script.raku', code: 'my $k = %*ENV<RAKU_SECRET>;\n', expect: ['RAKU_SECRET'] },
  { id: 'dart', file: 'main.dart', code: "final a = Platform.environment['DART_API_KEY'];\nconst b = String.fromEnvironment('FLUTTER_ENV', defaultValue: 'prod');\n", expect: ['DART_API_KEY', 'FLUTTER_ENV'] },
  { id: 'elixir', file: 'config.ex', code: 'a = System.fetch_env!("ELIXIR_SECRET_KEY_BASE")\nb = System.get_env("ELIXIR_PORT", "4000")\n', expect: ['ELIXIR_SECRET_KEY_BASE', 'ELIXIR_PORT'] },
  { id: 'erlang', file: 'app.erl', code: 'Val = os:getenv("ERLANG_NODE_COOKIE").\n', expect: ['ERLANG_NODE_COOKIE'] },
  { id: 'gleam', file: 'main.gleam', code: 'let key = envoy.get("GLEAM_API_KEY")\n', expect: ['GLEAM_API_KEY'] },
  { id: 'haskell', file: 'Main.hs', code: 'main = do\n  a <- getEnv "HASKELL_DB_URL"\n  b <- lookupEnv "HASKELL_PORT"\n', expect: ['HASKELL_DB_URL', 'HASKELL_PORT'] },
  { id: 'ocaml', file: 'main.ml', code: 'let a = Sys.getenv "OCAML_TOKEN"\nlet b = Sys.getenv_opt "OCAML_DEBUG"\n', expect: ['OCAML_TOKEN', 'OCAML_DEBUG'] },
  { id: 'purescript', file: 'Main.purs', code: 'val <- Process.lookupEnv "PURESCRIPT_API"\n', expect: ['PURESCRIPT_API'] },
  { id: 'rescript', file: 'App.res', code: 'let k = Env.get("RESCRIPT_KEY")\n', expect: ['RESCRIPT_KEY'] },
  { id: 'racket', file: 'main.rkt', code: '(define k (getenv "RACKET_API_KEY"))\n', expect: ['RACKET_API_KEY'] },
  { id: 'commonlisp', file: 'main.lisp', code: '(defparameter *k* (uiop:getenv "LISP_SECRET"))\n', expect: ['LISP_SECRET'] },
  { id: 'scheme', file: 'main.scm', code: '(define k (get-environment-variable "SCHEME_KEY"))\n', expect: ['SCHEME_KEY'] },
  { id: 'smalltalk', file: 'app.st', code: "key := OSEnvironment current at: 'SMALLTALK_KEY'.\n", expect: ['SMALLTALK_KEY'] },
  { id: 'ballerina', file: 'main.bal', code: 'string k = os:getEnv("BALLERINA_KEY");\n', expect: ['BALLERINA_KEY'] },
  { id: 'coldfusion', file: 'app.cfc', code: 'k = server.system.environment.CFML_API_KEY;\n', expect: ['CFML_API_KEY'] },
  { id: 'abap', file: 'zapp.abap', code: "CALL 'C_SAPGPARAM' ID 'GETENV' FIELD 'ABAP_SYS_KEY'.\n", expect: ['ABAP_SYS_KEY'] },
  { id: 'apex', file: 'Service.cls', code: 'String k = System.Label.APEX_ENDPOINT_URL;\n', expect: ['APEX_ENDPOINT_URL'] },

  // --- Scripting, Shells, Data Science, Game & Web3 (28) ---
  { id: 'bash', file: 'deploy.sh', code: '#!/usr/bin/env bash\necho "${BASH_DEPLOY_TOKEN:?missing}"\nPORT="${BASH_PORT:-8080}"\n', expect: ['BASH_DEPLOY_TOKEN', 'BASH_PORT'] },
  { id: 'zsh', file: 'run.zsh', code: 'echo "$ZSH_API_KEY"\n', expect: ['ZSH_API_KEY'] },
  { id: 'fish', file: 'run.fish', code: 'echo $FISH_API_KEY\n', expect: ['FISH_API_KEY'] },
  { id: 'ksh', file: 'run.ksh', code: 'echo "${KSH_TARGET_HOST}"\n', expect: ['KSH_TARGET_HOST'] },
  { id: 'csh', file: 'run.csh', code: 'echo "$CSH_BUILD_DIR"\n', expect: ['CSH_BUILD_DIR'] },
  { id: 'powershell', file: 'deploy.ps1', code: '$token = $env:PS_DEPLOY_TOKEN\n', expect: ['PS_DEPLOY_TOKEN'] },
  { id: 'batch', file: 'build.bat', code: 'REM %COMMENTED_VAR%\necho %BATCH_API_KEY%\n', expect: ['BATCH_API_KEY'] },
  { id: 'nushell', file: 'script.nu', code: 'let k = $env.NU_API_TOKEN\nlet o = $env.NU_OPTIONAL?\n', expect: ['NU_API_TOKEN', 'NU_OPTIONAL'] },
  { id: 'lua', file: 'init.lua', code: '-- os.getenv("IGNORED")\nlocal k = os.getenv("LUA_REDIS_URL")\n', expect: ['LUA_REDIS_URL'] },
  { id: 'tcl', file: 'run.tcl', code: 'puts $env(TCL_DB_HOST)\n', expect: ['TCL_DB_HOST'] },
  { id: 'awk', file: 'parse.awk', code: 'BEGIN { print ENVIRON["AWK_DATA_DIR"] }\n', expect: ['AWK_DATA_DIR'] },
  { id: 'rlang', file: 'analysis.R', code: 'k <- Sys.getenv("R_SNOWFLAKE_KEY")\n', expect: ['R_SNOWFLAKE_KEY'] },
  { id: 'julia', file: 'model.jl', code: 'k = ENV["JULIA_DATA_URL"]\np = get(ENV, "JULIA_THREADS", "4")\n', expect: ['JULIA_DATA_URL', 'JULIA_THREADS'] },
  { id: 'matlab', file: 'compute.m', code: "k = getenv('MATLAB_LICENSE_KEY');\n", expect: ['MATLAB_LICENSE_KEY'] },
  { id: 'sas', file: 'etl.sas', code: '%let k = %sysget(SAS_WAREHOUSE_KEY);\n', expect: ['SAS_WAREHOUSE_KEY'] },
  { id: 'stata', file: 'clean.do', code: 'local k : env STATA_DATA_PATH\n', expect: ['STATA_DATA_PATH'] },
  { id: 'sql', file: 'model.sql', code: "SELECT * FROM {{ env_var('DBT_SCHEMA', 'public') }}.users;\n", expect: ['DBT_SCHEMA'] },
  { id: 'nix', file: 'flake.nix', code: 'let token = builtins.getEnv "NIX_CACHE_TOKEN"; in token\n', expect: ['NIX_CACHE_TOKEN'] },
  { id: 'starlark', file: 'deps.bzl', code: 'v = repository_ctx.os.environ["BAZEL_AUTH_TOKEN"]\n', expect: ['BAZEL_AUTH_TOKEN'] },
  { id: 'vimscript', file: 'plugin.vim', code: "let g:key = getenv('VIM_COPILOT_KEY')\n", expect: ['VIM_COPILOT_KEY'] },
  { id: 'elisp', file: 'init.el', code: '(setq api-key (getenv "EMACS_OPENAI_KEY"))\n', expect: ['EMACS_OPENAI_KEY'] },
  { id: 'autohotkey', file: 'macro.ahk', code: 'val := EnvGet("AHK_WEBHOOK_URL")\n', expect: ['AHK_WEBHOOK_URL'] },
  { id: 'applescript', file: 'notify.applescript', code: 'set k to system attribute "APPLE_API_TOKEN"\n', expect: ['APPLE_API_TOKEN'] },
  { id: 'gdscript', file: 'net.gd', code: 'var url = OS.get_environment("GODOT_SERVER_URL")\n', expect: ['GODOT_SERVER_URL'] },
  { id: 'solidity', file: 'Deploy.s.sol', code: 'uint256 pk = vm.envUint("DEPLOYER_PRIVATE_KEY");\nstring memory rpc = vm.envOr("RPC_URL", "http://localhost:8545");\n', expect: ['DEPLOYER_PRIVATE_KEY', 'RPC_URL'] },
  { id: 'prolog', file: 'rules.pro', code: "load :- getenv('PROLOG_KB_PATH', P).\n", expect: ['PROLOG_KB_PATH'] },
  { id: 'janet', file: 'app.janet', code: '(def k (os/getenv "JANET_SECRET"))\n', expect: ['JANET_SECRET'] },
  { id: 'haxe', file: 'Main.hx', code: 'var k = Sys.getEnv("HAXE_GAME_KEY");\n', expect: ['HAXE_GAME_KEY'] },

  // --- Cloud, Containers, CI/CD, IaC, Servers & PaaS (35) ---
  { id: 'dockerfile', file: 'Dockerfile', code: 'FROM node:20\nARG BUILD_SHA\nENV APP_ENV=production\n', expect: ['BUILD_SHA', 'APP_ENV'] },
  { id: 'docker-compose', file: 'docker-compose.yml', code: 'services:\n  web:\n    environment:\n      - COMPOSE_DB_URL=${COMPOSE_DB_URL:?missing}\n      - COMPOSE_PORT=${COMPOSE_PORT:-8080}\n', expect: ['COMPOSE_DB_URL', 'COMPOSE_PORT'] },
  { id: 'kubernetes', file: 'k8s/deployment.yaml', code: 'apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - env:\n            - name: K8S_JWT_SECRET\n', expect: ['K8S_JWT_SECRET'] },
  { id: 'helm', file: 'charts/app/templates/deploy.yaml', code: 'env:\n  - name: HELM_REDIS_URL\n', expect: ['HELM_REDIS_URL'] },
  { id: 'github-actions', file: '.github/workflows/ci.yml', code: 'steps:\n  - run: npm test\n    env:\n      TOKEN: ${{ secrets.GHA_NPM_TOKEN }}\n      REGION: ${{ vars.GHA_REGION }}\n', expect: ['GHA_NPM_TOKEN', 'GHA_REGION'] },
  { id: 'gitlab-ci', file: '.gitlab-ci.yml', code: 'deploy:\n  script:\n    - curl -H "Auth: $GITLAB_DEPLOY_KEY" https://example.com\n', expect: ['GITLAB_DEPLOY_KEY'] },
  { id: 'circleci', file: '.circleci/config.yml', code: 'jobs:\n  build:\n    steps:\n      - run: echo "$CIRCLE_CUSTOM_TOKEN"\n', expect: ['CIRCLE_CUSTOM_TOKEN'] },
  { id: 'travis-ci', file: '.travis.yml', code: 'script:\n  - ./deploy.sh "$TRAVIS_DEPLOY_KEY"\n', expect: ['TRAVIS_DEPLOY_KEY'] },
  { id: 'azure-pipelines', file: 'azure-pipelines.yml', code: 'steps:\n  - script: echo $(AZURE_STORAGE_KEY)\n', expect: ['AZURE_STORAGE_KEY'] },
  { id: 'bitbucket-pipelines', file: 'bitbucket-pipelines.yml', code: 'pipelines:\n  default:\n    - step:\n        script:\n          - echo $BB_DEPLOY_KEY\n', expect: ['BB_DEPLOY_KEY'] },
  { id: 'jenkinsfile', file: 'Jenkinsfile', code: "pipeline { stages { stage('Deploy') { steps { sh env.JENKINS_DEPLOY_URL } } } }\n", expect: ['JENKINS_DEPLOY_URL'] },
  { id: 'buildkite', file: '.buildkite/pipeline.yml', code: 'steps:\n  - command: echo ${BUILDKITE_CUSTOM_SECRET}\n', expect: ['BUILDKITE_CUSTOM_SECRET'] },
  { id: 'terraform', file: 'variables.tf', code: 'variable "aws_kms_key_id" {\n  type = string\n}\n', expect: ['aws_kms_key_id'] },
  { id: 'terragrunt', file: 'terragrunt.hcl', code: 'locals { region = get_env("TG_AWS_REGION", "us-east-1") }\n', expect: ['TG_AWS_REGION'] },
  { id: 'ansible', file: 'playbooks/site.yml', code: "- debug: msg=\"{{ lookup('env', 'ANSIBLE_VAULT_KEY') }}\"\n", expect: ['ANSIBLE_VAULT_KEY'] },
  { id: 'packer', file: 'image.pkr.hcl', code: 'variable "token" { default = env("PACKER_AWS_TOKEN") }\n', expect: ['PACKER_AWS_TOKEN'] },
  { id: 'vagrant', file: 'Vagrantfile', code: 'Vagrant.configure("2") { |c| c.vm.box = ENV["VAGRANT_BOX_NAME"] }\n', expect: ['VAGRANT_BOX_NAME'] },
  { id: 'puppet', file: 'init.pp', code: "$key = $facts['PUPPET_SECRET_KEY']\n", expect: ['PUPPET_SECRET_KEY'] },
  { id: 'makefile', file: 'Makefile', code: 'DEPLOY_ENV ?= staging\nifndef RELEASE_TOKEN\nendif\n', expect: ['DEPLOY_ENV', 'RELEASE_TOKEN'] },
  { id: 'cmake', file: 'CMakeLists.txt', code: 'set(SDK_DIR $ENV{CMAKE_SDK_ROOT})\n', expect: ['CMAKE_SDK_ROOT'] },
  { id: 'justfile', file: 'Justfile', code: "key := env_var('JUST_API_KEY')\nport := env_var_or_default('JUST_PORT', '3000')\n", expect: ['JUST_API_KEY', 'JUST_PORT'] },
  { id: 'taskfile', file: 'Taskfile.yml', code: 'tasks:\n  run:\n    cmds:\n      - echo {{.TASK_API_URL}}\n', expect: ['TASK_API_URL'] },
  { id: 'nginx', file: 'nginx.conf', code: 'env NGINX_UPSTREAM_HOST;\n', expect: ['NGINX_UPSTREAM_HOST'] },
  { id: 'caddy', file: 'Caddyfile', code: '{$CADDY_DOMAIN:localhost} {\n  reverse_proxy {$CADDY_BACKEND}\n}\n', expect: ['CADDY_DOMAIN', 'CADDY_BACKEND'] },
  { id: 'haproxy', file: 'haproxy.cfg', code: 'server app1 "${HAPROXY_BACKEND_HOST}":8080\n', expect: ['HAPROXY_BACKEND_HOST'] },
  { id: 'systemd', file: 'app.service', code: '[Service]\nPassEnvironment=SYSTEMD_DB_URL\nEnvironment="SYSTEMD_PORT=8080"\n', expect: ['SYSTEMD_DB_URL', 'SYSTEMD_PORT'] },
  { id: 'supervisor', file: 'supervisord.conf', code: '[program:app]\ncommand=/app --token=%(ENV_SUPERVISOR_TOKEN)s\n', expect: ['SUPERVISOR_TOKEN'] },
  { id: 'prisma', file: 'prisma/schema.prisma', code: 'datasource db {\n  provider = "postgresql"\n  url = env("PRISMA_DATABASE_URL")\n}\n', expect: ['PRISMA_DATABASE_URL'] },
  { id: 'serverless', file: 'serverless.yml', code: 'provider:\n  environment:\n    KEY: ${env:SLS_STRIPE_KEY}\n', expect: ['SLS_STRIPE_KEY'] },
  { id: 'netlify', file: 'netlify.toml', code: '[build.environment]\n  API = "${NETLIFY_API_URL}"\n', expect: ['NETLIFY_API_URL'] },
  { id: 'flyio', file: 'fly.toml', code: '[env]\n  FLY_PRIMARY_REGION = "iad"\n', expect: ['FLY_PRIMARY_REGION'] },
  { id: 'wrangler', file: 'wrangler.toml', code: '[vars]\n  CF_WORKER_ENV = "production"\n', expect: ['CF_WORKER_ENV'] },
  { id: 'render', file: 'render.yaml', code: 'services:\n  - envVars:\n      - key: RENDER_SECRET_KEY\n', expect: ['RENDER_SECRET_KEY'] },
  { id: 'otel', file: 'otel-collector.yaml', code: 'exporters:\n  otlp:\n    headers:\n      api-key: ${env:OTEL_API_KEY}\n', expect: ['OTEL_API_KEY'] },
  { id: 'supabase', file: 'supabase/config.toml', code: '[auth.external.github]\nsecret = "env(SUPABASE_GH_SECRET)"\n', expect: ['SUPABASE_GH_SECRET'] },
  { id: 'npmrc', file: '.npmrc', code: '//registry.npmjs.org/:_authToken=${NPM_PUBLISH_TOKEN}\n', expect: ['NPM_PUBLISH_TOKEN'] },
];

test(`Registry supports at least 100 distinct coding languages & environments (actual: ${listLanguages().length})`, () => {
  const langs = listLanguages();
  assert.ok(langs.length >= 100, `Expected >= 100 languages/environments, got ${langs.length}`);
  assert.ok(LANGUAGE_FIXTURES.length >= 100, `Expected >= 100 tested language fixtures, got ${LANGUAGE_FIXTURES.length}`);
});

test(`All ${LANGUAGE_FIXTURES.length} language & environment fixtures extract expected variables accurately`, () => {
  const rootBase = fs.mkdtempSync(path.join(os.tmpdir(), 'envy-langs-'));
  try {
    let passed = 0;
    for (const fx of LANGUAGE_FIXTURES) {
      const dir = path.join(rootBase, fx.id);
      const abs = path.join(dir, fx.file);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, fx.code, 'utf8');

      const manifest = scanProject(dir);
      const foundNames = new Set(manifest.variables.map((v) => v.name));

      for (const expectedVar of fx.expect) {
        assert.ok(
          foundNames.has(expectedVar),
          `Language "${fx.id}" (${fx.file}): expected "${expectedVar}", found [${[...foundNames].join(', ')}]`,
        );
      }
      passed++;
    }
    assert.equal(passed, LANGUAGE_FIXTURES.length);
  } finally {
    fs.rmSync(rootBase, { recursive: true, force: true });
  }
});
