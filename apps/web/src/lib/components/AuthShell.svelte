<script lang="ts">
	import type { Snippet } from 'svelte';
	import dmailMark from '../assets/dmail-mark.svg';

	let {
		title,
		subtitle = '',
		children
	}: { title: string; subtitle?: string; children: Snippet } = $props();
</script>

<svelte:head>
	<title>{title} — Dmail</title>
</svelte:head>

<main
	class="relative flex min-h-screen items-center justify-center overflow-hidden bg-slate-50 px-4 py-10 text-slate-900 dark:bg-slate-950 dark:text-slate-100"
>
	<div
		aria-hidden="true"
		class="pointer-events-none absolute inset-x-0 top-0 -z-10 h-[28rem] bg-gradient-to-b from-blue-100 via-sky-50 to-transparent dark:from-blue-950/60 dark:via-slate-950 dark:to-transparent"
	></div>

	<div class="w-full max-w-md">
		<div class="mb-6 flex justify-center">
			<a
				href="/"
				class="flex items-center gap-3 rounded-lg focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
			>
				<img src={dmailMark} alt="" class="h-11 w-11" width="44" height="44" />
				<span class="text-2xl font-bold tracking-tight">Dmail</span>
			</a>
		</div>

		<section
			class="rounded-3xl border border-slate-200/80 bg-white p-6 shadow-xl shadow-blue-950/5 sm:p-8 dark:border-slate-800 dark:bg-slate-900/80"
		>
			<h1 class="text-2xl font-bold tracking-tight text-slate-950 dark:text-white">{title}</h1>
			{#if subtitle}
				<p class="mt-2 text-sm leading-6 text-slate-600 dark:text-slate-300">{subtitle}</p>
			{/if}
			<div class="mt-6">
				{@render children()}
			</div>
		</section>

		<p class="mt-5 text-center text-xs text-slate-500 dark:text-slate-400">
			<a
				href="/"
				class="rounded hover:text-slate-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:hover:text-slate-200"
			>
				Back to home
			</a>
		</p>
	</div>
</main>
