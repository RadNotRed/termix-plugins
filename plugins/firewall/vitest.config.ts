import { pluginVitestConfig } from '@termix-ssh/plugin-sdk/vitest-preset';
const config = pluginVitestConfig(import.meta.url);
config.test.projects[0].test.include.push('tests/*.test.ts');
export default config;
