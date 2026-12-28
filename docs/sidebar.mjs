// The sidebar, in reading order.
export default [
	{
		label: 'Start',
		items: [
			{ label: 'Getting started', slug: 'getting-started' },
			{ label: 'Testing a codec', slug: 'testing' },
		],
	},
	{
		label: 'Writing codecs',
		items: [
			{ label: 'Codecs', slug: 'codecs' },
			{ label: 'Devices on a LAN', slug: 'ip-codecs' },
			{ label: 'Libraries', slug: 'libraries' },
			{ label: 'Native codecs in Rust', slug: 'native-codecs' },
			{ label: 'The host API', slug: 'host-api' },
		],
	},
	{
		label: 'Running it',
		items: [
			{ label: 'The service', slug: 'service' },
			{ label: 'Extension modules', slug: 'packages' },
			{ label: 'Deploying', slug: 'deploying' },
			{ label: 'Security', slug: 'security' },
		],
	},
	{
		label: 'Project',
		items: [
			{ label: 'Proposing a host call', slug: 'host-calls' },
			{ label: 'Compatibility and performance', slug: 'compatibility' },
		],
	},
];
