try {
	const stored = localStorage.getItem('dmail-theme') || 'system';
	const dark =
		stored === 'dark' ||
		(stored === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
	document.documentElement.classList.toggle('dark', dark);
} catch {}
