function checkAlerts() {
  fetch("/api/alerts").then(r => r.json()).then(data => {
    const bar = document.getElementById("alert-bar");
    if (bar && data.length) {
      bar.style.display = "block";
      bar.innerHTML = "⚠ " + data[0].message + " (" + data[0].timestamp + ")";
    }
  });
}
setInterval(checkAlerts, 5000);
checkAlerts();