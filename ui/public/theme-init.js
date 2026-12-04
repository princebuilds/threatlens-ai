try {
  var saved = localStorage.getItem("color-scheme") || "dark";
  if (saved === "light" || saved === "dark") {
    var meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute("content", saved);
  }
} catch (e) {}
