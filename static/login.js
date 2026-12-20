const savedTheme = localStorage.getItem('agentos_theme');
if (savedTheme === 'dark') {
  document.documentElement.setAttribute('data-theme', 'dark');
}

const form = document.querySelector('#login-form');
const input = document.querySelector('#token-input');
const errBox = document.querySelector('#login-error');

form.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  errBox.hidden = true;
  const token = input.value.trim();
  if (!token) return;
  try {
    const resp = await fetch('/api/auth/login', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      errBox.textContent = data.detail || data.error || 'Authentication failed';
      errBox.hidden = false;
      return;
    }
    location.replace('/');
  } catch {
    errBox.textContent = 'Unable to reach AgentOS server';
    errBox.hidden = false;
  }
});

