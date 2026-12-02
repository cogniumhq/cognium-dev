const out = document.getElementById('out');

function greet(name) {
  fetch('/api/greet?name=' + encodeURIComponent(name))
    .then(response => response.json())
    .then(data => {
      out.innerHTML = data.message;
      document.getElementById('len').innerHTML = data.length;
    });
}

async function showVersion() {
  const response = await fetch('/api/version');
  const data = await response.json();
  document.getElementById('version').innerHTML = data.notes;
}

async function showNews() {
  const response = await fetch('/api/news');
  const news = await response.json();
  document.getElementById('news').innerHTML = news.html;
}

greet('visitor');
showVersion();
showNews();
