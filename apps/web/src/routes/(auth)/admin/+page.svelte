<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import dmailMark from '../../../lib/assets/dmail-mark.svg';
	import { ApiError } from '../../../lib/api';
	import { fetchSession, logout, type AdminSummary } from '../../../lib/auth';

	let admin = $state<AdminSummary | null>(null);
	let loading = $state(true);
	let loadError = $state('');
	let actionError = $state('');
	let actionInProgress = $state<'current' | 'all' | null>(null);

	onMount(() => {
		void initialise();
	});

	async function initialise() {
		loading = true;
		loadError = '';
		try {
			const session = await fetchSession();
			if (!session.authenticated) {
				await goto('/login', { replaceState: true });
				return;
			}
			if (!session.verified) {
				await goto('/login/totp', { replaceState: true });
				return;
			}
			admin = session.admin;
		} catch (error) {
			loadError =
				error instanceof ApiError ? error.message : 'Unable to load your session. Please try again.';
		} finally {
			loading = false;
		}
	}

	async function handleLogout(scope: 'current' | 'all') {
		actionError = '';
		actionInProgress = scope;
		try {
			await logout(scope);
			await goto('/login', { replaceState: true });
		} catch (error) {
			actionError =
				error instanceof ApiError ? error.message : 'Unable to sign out. Please try again.';
		} finally {
			actionInProgress = null;
		}
	}

	const secondaryButtonClass =
		'inline-flex items-center justify-center rounded-xl border border-slate-300 px-4 py-2.5 text-sm font-semibold text-slate-800 transition hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800';
</script>

<svelte:head>
	<title>Admin — Dmail</title>
</svelte:head>

<div class="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
	<header class="border-b border-slate-200 bg-white/80 backdrop-blur dark:border-slate-800 dark:bg-slate-900/70">
		<div class="mx-auto flex max-w-5xl items-center justify-between gap-4 px-6 py-4">
			<a
				href="/admin"
				class="flex items-center gap-3 rounded-lg focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
			>
				<img src={dmailMark} alt="" class="h-9 w-9" width="36" height="36" />
				<span class="text-lg font-bold tracking-tight">Dmail</span>
				<span
					class="rounded-full bg-blue-600/10 px-2.5 py-1 text-xs font-semibold text-blue-700 dark:bg-blue-400/10 dark:text-blue-200"
				>
					Admin
				</span>
			</a>
			{#if admin}
				<div class="flex items-center gap-3">
					<span class="hidden text-sm text-slate-600 sm:inline dark:text-slate-300">{admin.email}</span>
					<button
						type="button"
						class="{secondaryButtonClass} px-3 py-2 text-xs"
						disabled={actionInProgress !== null}
						onclick={() => void handleLogout('current')}
					>
						{actionInProgress === 'current' ? 'Signing out…' : 'Sign out'}
					</button>
				</div>
			{/if}
		</div>
	</header>

	<main class="mx-auto max-w-5xl px-6 py-10">
		{#if loading}
			<p class="text-sm text-slate-600 dark:text-slate-300" role="status">Loading admin session…</p>
		{:else if loadError}
			<div
				role="alert"
				class="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
			>
				{loadError}
			</div>
			<button type="button" class="{secondaryButtonClass} mt-4" onclick={() => void initialise()}>
				Try again
			</button>
		{:else if admin}
			<div class="max-w-2xl">
				<p class="text-sm font-semibold uppercase tracking-[0.18em] text-blue-700 dark:text-blue-300">
					Admin console
				</p>
				<h1 class="mt-3 text-3xl font-bold tracking-tight text-slate-950 dark:text-white">
					Welcome, {admin.name}
				</h1>
				<p class="mt-4 leading-7 text-slate-600 dark:text-slate-300">
					You are signed in as a superadmin with verified two-factor authentication. The admin
					console is being built in small, tested steps; domain, mailbox, and mail-server management
					will appear here as each part is completed.
				</p>
			</div>

			{#if actionError}
				<div
					role="alert"
					class="mt-6 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
				>
					{actionError}
				</div>
			{/if}

			<div class="mt-8 grid gap-5 md:grid-cols-2">
				<section class="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900/60">
					<h2 class="text-base font-semibold text-slate-950 dark:text-white">Account security</h2>
					<dl class="mt-4 space-y-3 text-sm">
						<div class="flex items-center justify-between gap-4">
							<dt class="text-slate-600 dark:text-slate-300">Administrator</dt>
							<dd class="text-right font-medium">{admin.email}</dd>
						</div>
						<div class="flex items-center justify-between gap-4">
							<dt class="text-slate-600 dark:text-slate-300">Role</dt>
							<dd class="font-medium capitalize">{admin.role}</dd>
						</div>
						<div class="flex items-center justify-between gap-4">
							<dt class="text-slate-600 dark:text-slate-300">Two-factor authentication</dt>
							<dd>
								<span
									class="inline-flex items-center rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-semibold text-emerald-700 ring-1 ring-inset ring-emerald-600/20 dark:text-emerald-300"
								>
									Enabled
								</span>
							</dd>
						</div>
					</dl>
					<button
						type="button"
						class="{secondaryButtonClass} mt-6 w-full"
						disabled={actionInProgress !== null}
						onclick={() => void handleLogout('all')}
					>
						{actionInProgress === 'all' ? 'Signing out everywhere…' : 'Sign out of all sessions'}
					</button>
				</section>

				<section class="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900/60">
					<h2 class="text-base font-semibold text-slate-950 dark:text-white">Coming next</h2>
					<ul class="mt-4 space-y-3 text-sm leading-6 text-slate-600 dark:text-slate-300">
						<li class="flex gap-3">
							<span class="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							Connect the Stalwart mail engine and show server health
						</li>
						<li class="flex gap-3">
							<span class="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							Manage domains, mailboxes, aliases, and DNS records
						</li>
						<li class="flex gap-3">
							<span class="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							Backups, notifications, and verified automatic updates
						</li>
						<li class="flex gap-3">
							<span class="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							Webmail and self-service for mailbox users
						</li>
					</ul>
				</section>
			</div>

			<p class="mt-8 text-xs text-slate-500 dark:text-slate-400">
				Session status: authenticated and TOTP-verified. Sessions expire after 12 hours or 30
				minutes of inactivity.
			</p>
		{/if}
	</main>
</div>
