document.getElementById('login-form').onsubmit = async function(e) {
  e.preventDefault();
  document.getElementById('login-error').style.display = 'none';
  const username = document.getElementById('login-username').value.trim();
  const password = document.getElementById('login-password').value;
  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const data = await res.json();
    if (res.ok && data.token) {
      localStorage.setItem('transpro_admin_jwt', data.token);
      document.cookie = "jwt=" + data.token + "; path=/";
      window.location.href = '/admin.html';
    } else {
      document.getElementById('login-error').innerText = data.error || 'Login failed';
      document.getElementById('login-error').style.display = 'block';
    }
  } catch (err) {
    document.getElementById('login-error').innerText = 'Network error';
    document.getElementById('login-error').style.display = 'block';
  }
};
