<script lang="ts">
	import './layout.css';
	import dmailMark from '#lib/assets/dmail-mark.svg';
	import type { LayoutProps } from './$types';

	let { children }: LayoutProps = $props();
</script>

<svelte:head>
	<title>Dmail Mail Server</title>
	<meta
		name="description"
		content="Dmail is a free, open-source, self-hosted mail server packaged as a simple, secure, memory-optimized web app."
	/>
	<meta name="theme-color" content="#1d4ed8" />
	<link rel="icon" type="image/svg+xml" href={dmailMark} />
</svelte:head>

{@render children()}
