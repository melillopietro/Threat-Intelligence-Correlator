const path = require('path');
/** @type {import('next').NextConfig} */
module.exports = {
  output: 'standalone',
  reactStrictMode: true,
  poweredByHeader: false,
  sassOptions: { includePaths: [path.join(__dirname, 'node_modules')], quietDeps: true, silenceDeprecations: ['import', 'global-builtin', 'mixed-decls'] },
};
