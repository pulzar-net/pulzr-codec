// The pulzr-codec docs: Starlight with the shared Pulzr theme
// (github.com/pulzar-net/docs-theme). Pages are in src/content/docs. Built and
// published by .github/workflows/docs.yml.
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { pulzarPlugins } from '@pulzr/docs-theme';
import sidebar from './sidebar.mjs';

export default defineConfig({
	site: 'https://oss.pulzr.net',
	base: '/pulzr-codec',
	build: { format: 'file' },
	integrations: [
		starlight({
			title: 'pulzr-codec',
			description: 'A sandboxed WebAssembly runtime for IoT device codecs: JavaScript and Rust, with a small versioned host API.',
			plugins: pulzarPlugins({ project: 'pulzr-codec' }),
			sidebar,
		}),
	],
});
