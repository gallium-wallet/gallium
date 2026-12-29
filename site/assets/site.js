// Screenshots open large in a dialog; without this script they open as
// plain images.
(function () {
  var box = document.getElementById("lightbox");
  if (!box || !box.showModal) return;
  var img = box.querySelector("img");
  document.querySelectorAll("a[data-lightbox]").forEach(function (a) {
    a.addEventListener("click", function (e) {
      e.preventDefault();
      img.src = a.getAttribute("href");
      img.alt = a.querySelector("img").alt;
      box.showModal();
    });
  });
  box.addEventListener("click", function (e) {
    if (e.target === box || e.target === img) box.close();
  });
})();
