async function loadProfile(bio) {
  const res = await fetch('/api/profile?bio=' + encodeURIComponent(bio));
  const profile = await res.json();
  document.getElementById('bio').innerHTML = profile.bio;
  document.getElementById('name').innerHTML = profile.name;
}

async function loadHealth() {
  const res = await fetch('/api/health');
  const health = await res.json();
  document.getElementById('health').innerHTML = health.status;
}

loadProfile('hello');
loadHealth();
