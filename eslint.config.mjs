import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

let tsParser = null;
try {
  const paths = process.env.SCANNER_ESLINT_NODE_MODULES
    ? [process.env.SCANNER_ESLINT_NODE_MODULES]
    : undefined;
  tsParser = require(require.resolve("@typescript-eslint/parser", paths ? { paths } : undefined));
} catch {
  // Standalone eslint without @typescript-eslint/parser still scans JS/JSX files.
}

const ignores = [
  "**/node_modules/**",
  "**/vendor/**",
  "**/dist/**",
  "**/build/**",
  "**/.next/**",
  "**/target/**",
  "**/Pods/**",
  "**/.venv/**",
  "**/venv/**",
  "**/*.min.js",
];

const sharedRules = {
  // Security and bug rules
  "no-eval": "error",
  "no-implied-eval": "error",
  "no-new-func": "error",
  "no-script-url": "error",
  "no-unreachable": "error",
  "no-constant-condition": "error",
  "no-dupe-keys": "error",
  "no-duplicate-case": "error",
  "no-loss-of-precision": "error",
  "no-self-assign": "error",
  "no-self-compare": "error",
  "no-unsafe-finally": "error",
  "no-unsafe-negation": "error",
  "valid-typeof": "error",
  eqeqeq: "error",
  "no-unused-vars": "error",
  // Simplification and complexity rules
  complexity: ["warn", 12],
  "no-var": "warn",
  "prefer-const": "warn",
  "no-lonely-if": "warn",
  "no-unneeded-ternary": "warn",
  "no-useless-return": "warn",
  "no-else-return": "warn",
  "object-shorthand": "warn",
  "prefer-template": "warn",
  "no-extra-boolean-cast": "warn",
};

const config = [
  { ignores },
  {
    files: ["**/*.js", "**/*.mjs", "**/*.cjs", "**/*.jsx"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "module",
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
    rules: sharedRules,
  },
];

if (tsParser) {
  config.push({
    files: ["**/*.ts", "**/*.tsx"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "module",
      parser: tsParser,
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
    // Core no-unused-vars flags TypeScript type/interface declarations as unused.
    rules: { ...sharedRules, "no-unused-vars": "off" },
  });
}

export default config;
