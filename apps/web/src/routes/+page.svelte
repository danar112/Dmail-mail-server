<script lang="ts">
	import { onMount } from 'svelte';
	import dmailMark from '#lib/assets/dmail-mark.svg';

	type HealthResponse = {
		status: string;
		service: string;
		version: string;
	};

	type HealthState =
		| { kind: 'checking' }
		| { kind: 'online'; version: string }
		| { kind: 'offline' };

	const githubUrl = 'https://github.com/danar112/Dmail-mail-server';
	const installUrl = `${githubUrl}/blob/main/docs/INSTALL.md`;
	const changelogUrl = `${githubUrl}/blob/main/CHANGELOG.md`;
	const licenseUrl = `${githubUrl}/blob/main/LICENSE`;

	let health = $state<HealthState>({ kind: 'checking' });

	const statusLabel = $derived(
		health.kind === 'online'
			? `Running v${health.version}`
			: health.kind === 'offline'
				? 'API not connected'
				: 'Checking server…'
	);

	const statusTone = $derived(
		health.kind === 'online'
			? 'bg-emerald-500/10 text-emerald-700 ring-emerald-600/20 dark:text-emerald-300'
			: health.kind === 'offline'
				? 'bg-amber-500/10 text-amber-700 ring-amber-600/20 dark:text-amber-300'
				: 'bg-slate-500/10 text-slate-600 ring-slate-500/20 dark:text-slate-300'
	);

	const features = [
		{
			title: 'Lean by design',
			description:
				'Two containers: a proven mail engine and the Dmail control plane. No ClamAV, Redis, or extra database container in the default stack.',
			icon: 'M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01'
		},
		{
			title: 'Memory, measured',
			description:
				'Reproducible idle and load RAM benchmarks with soft per-container budgets, published reports, and >10% regression detection.',
			icon: 'M3 3v18h18M7 14l3-3 3 2 4-5'
		},
		{
			title: 'Complete mail stack',
			description:
				'SMTP, IMAP, POP3, and JMAP through Stalwart, plus Thunderbird autoconfig and Outlook Autodiscover endpoints for fast client setup.',
			icon: 'M4 6h16v12H4zM22 7 12 13 2 7'
		},
		{
			title: 'Secure defaults',
			description:
				'TOTP-protected admin access, app passwords for mail clients, encrypted secrets, isolated email rendering, DKIM key rotation, and no default credentials.',
			icon: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'
		},
		{
			title: 'Dmail Doctor',
			description:
				'Guided checks for DNS, ports, TLS, PTR, time sync, disk, memory, and relay connectivity, plus full per-domain DNS checklists, structured JSON logs with request IDs, a searchable audit log, and a redacted diagnostics bundle.',
			icon: 'M3 12h4l2-7 4 14 2-7h6'
		},
		{
			title: 'Backups you can restore',
			description:
				'Application-consistent local and S3-compatible backups with optional client-side ChaCha20-Poly1305 encryption, configurable retention, and a documented restore/decrypt path.',
			icon: 'M3 4h18v5H3zM5 9v11h14V9M10 13h4'
		},
		{
			title: 'Failure alerts that reach you',
			description:
				'Email and signed webhook notifications for backup failures, low disk, certificate expiry, queue buildup, and Stalwart outages.',
			icon: 'M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0'
		},
		{
			title: 'Abuse limits built in',
			description:
				'Per-user and per-domain send throttles, recipient/message/attachment caps, and queue-spike warnings across SMTP and webmail.',
			icon: 'M12 3l7 4v5c0 5-3 8-7 9-4-1-7-4-7-9V7zM9 12l2 2 4-4'
		},
		{
			title: 'Safe updates',
			description:
				'Stable GitHub checks with Ed25519-signed manifests plus a host-side updater that backs up, pulls pinned digests, health-checks, and rolls back.',
			icon: 'M21 12a9 9 0 0 1-15.5 6.3M3 12a9 9 0 0 1 15.5-6.3M18 3v6h-6M6 21v-6h6'
		}
	] as const;

	onMount(() => {
		let cancelled = false;

		async function checkHealth() {
			try {
				const response = await fetch('/healthz', {
					headers: { accept: 'application/json' }
				});
				if (!response.ok) throw new Error(`Unexpected HTTP status ${response.status}`);

				const payload: unknown = await response.json();
				if (!isHealthResponse(payload) || payload.status !== 'ok' || payload.service !== 'dmail') {
					throw new Error('Unexpected health response');
				}

				if (!cancelled) health = { kind: 'online', version: payload.version };
			} catch {
				if (!cancelled) health = { kind: 'offline' };
			}
		}

		void checkHealth();

		return () => {
			cancelled = true;
		};
	});

	function isHealthResponse(value: unknown): value is HealthResponse {
		if (typeof value !== 'object' || value === null) return false;
		const record = value as Record<string, unknown>;
		return (
			typeof record.status === 'string' &&
			typeof record.service === 'string' &&
			typeof record.version === 'string'
		);
	}
</script>

<svelte:head>
	<title>Dmail Mail Server — Free, self-hosted email</title>
</svelte:head>

<div class="relative min-h-screen overflow-hidden">
	<div
		aria-hidden="true"
		class="pointer-events-none absolute inset-x-0 top-0 -z-10 h-[36rem] bg-gradient-to-b from-blue-100 via-sky-50 to-transparent dark:from-blue-950/60 dark:via-slate-950 dark:to-transparent"
	></div>

	<header class="mx-auto flex max-w-6xl items-center justify-between px-6 py-6 lg:px-8">
		<a
			href="/"
			class="flex items-center gap-3 rounded-lg focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
		>
			<img src={dmailMark} alt="" class="h-10 w-10" width="40" height="40" />
			<span class="text-xl font-bold tracking-tight">Dmail</span>
		</a>

		<div class="flex items-center gap-2 sm:gap-3">
			<a
				href="/account/login"
				class="rounded-xl bg-blue-700 px-4 py-2 text-sm font-semibold text-white transition hover:bg-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
			>
				Mailbox sign in
			</a>
			<a
				href="/login"
				class="rounded-xl border border-slate-300 bg-white/70 px-4 py-2 text-sm font-semibold text-slate-800 transition hover:bg-white focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-slate-700 dark:bg-slate-900/60 dark:text-slate-100 dark:hover:bg-slate-900"
			>
				Admin
			</a>
			<span
				class="hidden items-center gap-2 rounded-full border border-amber-300/70 bg-amber-50 px-3 py-1 text-xs font-semibold uppercase tracking-wide text-amber-800 sm:inline-flex dark:border-amber-400/30 dark:bg-amber-400/10 dark:text-amber-200"
			>
				<span class="h-1.5 w-1.5 rounded-full bg-amber-500"></span>
				Pre-alpha
			</span>
		</div>
	</header>

	<main>
		<section class="mx-auto max-w-6xl px-6 pb-16 pt-10 lg:px-8 lg:pb-24 lg:pt-16">
			<div class="grid items-center gap-14 lg:grid-cols-[1.15fr_0.85fr]">
				<div>
					<p class="text-sm font-semibold uppercase tracking-[0.18em] text-blue-700 dark:text-blue-300">
						Self-hosted mail, without the bloat
					</p>
					<h1
						class="mt-4 text-4xl font-bold tracking-tight text-slate-950 sm:text-5xl lg:text-6xl dark:text-white"
					>
						Your email. Your server.
						<span class="text-blue-700 dark:text-blue-300">Your rules.</span>
					</h1>
					<p class="mt-6 max-w-2xl text-lg leading-8 text-slate-600 dark:text-slate-300">
						Dmail is a free, open-source mail server web app that you run with Docker. It pairs the
						Stalwart mail engine with a focused Rust control plane and a modern web client, so you
						can manage domains, mailboxes, and backups without a heavy groupware stack.
					</p>

					<div class="mt-8 flex flex-wrap gap-3">
						<a
							href={installUrl}
							class="inline-flex items-center gap-2 rounded-xl bg-blue-700 px-5 py-3 text-sm font-semibold text-white shadow-sm transition hover:bg-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 dark:focus-visible:ring-offset-slate-950"
						>
							Read the installation guide
							<svg
								aria-hidden="true"
								viewBox="0 0 24 24"
								fill="none"
								stroke="currentColor"
								stroke-width="2"
								stroke-linecap="round"
								stroke-linejoin="round"
								class="h-4 w-4"
							>
								<path d="M5 12h14M13 6l6 6-6 6" />
							</svg>
						</a>
						<a
							href={githubUrl}
							class="inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white/70 px-5 py-3 text-sm font-semibold text-slate-800 transition hover:bg-white focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-slate-700 dark:bg-slate-900/60 dark:text-slate-100 dark:hover:bg-slate-900"
						>
							View on GitHub
						</a>
					</div>

					<dl class="mt-10 grid max-w-xl grid-cols-3 gap-5 border-t border-slate-200 pt-6 dark:border-slate-800">
						<div>
							<dt class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">RAM usage</dt>
							<dd class="mt-1 text-2xl font-bold tracking-tight">Optimized</dd>
						</div>
						<div>
							<dt class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">License</dt>
							<dd class="mt-1 text-2xl font-bold tracking-tight">MIT</dd>
						</div>
						<div>
							<dt class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Telemetry</dt>
							<dd class="mt-1 text-2xl font-bold tracking-tight">None</dd>
						</div>
					</dl>
				</div>

				<aside
					class="rounded-3xl border border-slate-200/80 bg-white/80 p-6 shadow-xl shadow-blue-950/5 backdrop-blur dark:border-slate-800 dark:bg-slate-900/70"
					aria-label="Dmail server status"
				>
					<div class="flex items-center justify-between gap-4">
						<div>
							<p class="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Server status</p>
							<p class="mt-1 text-lg font-semibold">Dmail control plane</p>
						</div>
						<span class={`inline-flex shrink-0 items-center rounded-full px-3 py-1 text-xs font-semibold ring-1 ring-inset ${statusTone}`}>
							{statusLabel}
						</span>
					</div>

					<div class="mt-6 rounded-2xl bg-slate-950 p-5 font-mono text-xs leading-6 text-slate-300 shadow-inner">
						<p><span class="text-slate-500">GET</span> /healthz</p>
						{#if health.kind === 'online'}
							<p class="mt-2 text-emerald-400">{'{'}</p>
							<p class="pl-4">"status": <span class="text-sky-300">"ok"</span>,</p>
							<p class="pl-4">"service": <span class="text-sky-300">"dmail"</span>,</p>
							<p class="pl-4">"version": <span class="text-sky-300">"{health.version}"</span></p>
							<p class="text-emerald-400">{'}'}</p>
						{:else if health.kind === 'offline'}
							<p class="mt-2 text-amber-300">API not reachable from this page.</p>
							<p class="mt-1 text-slate-500">Start the Rust server and open Dmail through the same origin.</p>
						{:else}
							<p class="mt-2 text-slate-400">Checking server…</p>
						{/if}
					</div>

					<div class="mt-6 space-y-3 text-sm text-slate-600 dark:text-slate-300">
						<p class="flex gap-2.5">
							<span class="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							<span><strong class="font-semibold text-slate-900 dark:text-white">Pre-alpha:</strong> the installer and webmail are still being built.</span>
						</p>
						<p class="flex gap-2.5">
							<span class="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							<span><strong class="font-semibold text-slate-900 dark:text-white">No server required</strong> to follow development: local Docker and tests come first.</span>
						</p>
						<p class="flex gap-2.5">
							<span class="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600"></span>
							<span><strong class="font-semibold text-slate-900 dark:text-white">Built in the open</strong> with a public changelog and versioned releases.</span>
						</p>
					</div>
				</aside>
			</div>
		</section>

		<section class="border-y border-slate-200 bg-white/60 py-16 dark:border-slate-800 dark:bg-slate-900/30">
			<div class="mx-auto max-w-6xl px-6 lg:px-8">
				<div class="max-w-2xl">
					<p class="text-sm font-semibold uppercase tracking-[0.18em] text-blue-700 dark:text-blue-300">Built for real self-hosting</p>
					<h2 class="mt-3 text-3xl font-bold tracking-tight text-slate-950 dark:text-white">Everything you need. Nothing you don't.</h2>
					<p class="mt-4 text-slate-600 dark:text-slate-300">
						The 1.0 release focuses on the daily work of running a reliable mail server. Advanced
						groupware and optional extras come later, when the foundation is solid.
					</p>
				</div>

				<ul class="mt-10 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
					{#each features as feature}
						<li class="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm transition hover:border-blue-200 hover:shadow-md dark:border-slate-800 dark:bg-slate-900/60 dark:hover:border-blue-900">
							<div class="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-600/10 text-blue-700 dark:bg-blue-400/10 dark:text-blue-300">
								<svg
									aria-hidden="true"
									viewBox="0 0 24 24"
									fill="none"
									stroke="currentColor"
									stroke-width="1.8"
									stroke-linecap="round"
									stroke-linejoin="round"
									class="h-5 w-5"
								>
									<path d={feature.icon} />
								</svg>
							</div>
							<h3 class="mt-4 text-base font-semibold text-slate-950 dark:text-white">{feature.title}</h3>
							<p class="mt-2 text-sm leading-6 text-slate-600 dark:text-slate-300">{feature.description}</p>
						</li>
					{/each}
				</ul>
			</div>
		</section>

		<section class="mx-auto max-w-6xl px-6 py-16 lg:px-8">
			<div class="grid gap-10 rounded-3xl border border-slate-200 bg-white p-8 shadow-sm sm:p-10 lg:grid-cols-[1fr_auto] lg:items-center dark:border-slate-800 dark:bg-slate-900/60">
				<div>
					<p class="text-sm font-semibold uppercase tracking-[0.18em] text-blue-700 dark:text-blue-300">Project status</p>
					<h2 class="mt-3 text-2xl font-bold tracking-tight text-slate-950 dark:text-white">Pre-alpha, built in small steps</h2>
					<p class="mt-3 max-w-2xl text-slate-600 dark:text-slate-300">
						Pre-release builds are available on GitHub. The admin console covers domains with public
						DNS verification and DKIM key rotation, mailboxes, aliases, outbound relay, queue/logs, a
						searchable/exportable audit log with configurable retention, and Dmail Doctor; mailbox users can sign in at
						<code class="font-mono text-xs">/account</code> to manage security, preferences,
						filters (including label actions), and vacation replies, and open the <code class="font-mono text-xs">/mail</code>
						webmail MVP with rich-text compose, autosaved drafts, attachments, archive,
						spam/not-spam feedback, bulk actions, custom labels, live refresh, optional
						browser notifications, conversation-thread panels, conversation grouping in
						message lists, quick filters, keyboard shortcuts, and compact density; admins can tune Stalwart's spam thresholds,
						domain lists, and security policy, manage scheduled local/S3-compatible backups
						with retention and restore CLI, configure email/webhook failure notifications, set
						anti-abuse send/recipient/size limits, download redacted diagnostics, run the RAM benchmark harness with
						per-container budgets and published reports, check stable GitHub releases with signed manifest verification
						in the Update Center with the host-side dmail-updater service, and recover locked-out accounts with the local
						break-glass CLI. Dmail also serves Thunderbird autoconfig and Outlook Autodiscover endpoints,
						with Nginx and Caddy reverse-proxy examples in deploy/. Stable release validation and
						remaining hardening are next.
					</p>
				</div>
				<div class="flex flex-wrap gap-3">
					<a
						href={changelogUrl}
						class="inline-flex items-center justify-center rounded-xl border border-slate-300 px-4 py-2.5 text-sm font-semibold text-slate-800 transition hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800"
					>
						Changelog
					</a>
					<a
						href={licenseUrl}
						class="inline-flex items-center justify-center rounded-xl border border-slate-300 px-4 py-2.5 text-sm font-semibold text-slate-800 transition hover:bg-slate-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800"
					>
						MIT License
					</a>
				</div>
			</div>
		</section>
	</main>

	<footer class="border-t border-slate-200 py-8 dark:border-slate-800">
		<div class="mx-auto flex max-w-6xl flex-col gap-3 px-6 text-sm text-slate-500 sm:flex-row sm:items-center sm:justify-between lg:px-8 dark:text-slate-400">
			<p>Dmail Mail Server — free and open source under the MIT License.</p>
			<p>Stalwart is a separate project licensed under AGPL-3.0. Dmail is not affiliated with Stalwart.</p>
		</div>
	</footer>
</div>
