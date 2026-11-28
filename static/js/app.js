document.addEventListener("DOMContentLoaded", () => {
  const fileInput = document.querySelector("#image");
  if (fileInput) {
    const zone = fileInput.closest(".upload-zone");
    const preview = zone.querySelector(".upload-preview");
    const label = zone.querySelector("[data-upload-label]");
    let previewUrl = null;

    const showFile = (file) => {
      if (!file) return;
      const allowedTypes = ["image/jpeg", "image/png", "image/webp"];
      if (!allowedTypes.includes(file.type)) {
        fileInput.value = "";
        label.textContent = "Choose a JPG, PNG or WebP photo";
        preview.hidden = true;
        zone.classList.remove("has-preview");
        return;
      }
      if (file.size > 8 * 1024 * 1024) {
        fileInput.value = "";
        label.textContent = "That file is over the 8 MB limit";
        preview.hidden = true;
        zone.classList.remove("has-preview");
        return;
      }
      if (previewUrl) URL.revokeObjectURL(previewUrl);
      previewUrl = URL.createObjectURL(file);
      preview.src = previewUrl;
      preview.hidden = false;
      zone.classList.add("has-preview");
      label.textContent = file.name;
    };

    fileInput.addEventListener("change", () => showFile(fileInput.files[0]));
    zone.addEventListener("dragover", (event) => {
      event.preventDefault();
      zone.classList.add("drag-over");
    });
    zone.addEventListener("dragleave", () => zone.classList.remove("drag-over"));
    zone.addEventListener("drop", (event) => {
      event.preventDefault();
      zone.classList.remove("drag-over");
      const file = event.dataTransfer.files[0];
      if (file) {
        const transfer = new DataTransfer();
        transfer.items.add(file);
        fileInput.files = transfer.files;
        showFile(file);
      }
    });
    window.addEventListener("beforeunload", () => {
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    });
  }

  const dialog = document.querySelector(".image-dialog");
  if (dialog) {
    const image = dialog.querySelector("img");
    const caption = dialog.querySelector("p");
    document.querySelectorAll("[data-image]").forEach((button) => {
      button.addEventListener("click", () => {
        image.src = button.dataset.image;
        image.alt = `Water report photo at ${button.dataset.location}`;
        caption.textContent = button.dataset.location;
        dialog.showModal();
      });
    });
    dialog.querySelector(".dialog-close").addEventListener("click", () => dialog.close());
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
  }

  document.querySelectorAll("[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm(form.dataset.confirm)) event.preventDefault();
    });
  });

  document.querySelectorAll(".flash-close").forEach((button) => {
    button.addEventListener("click", () => button.closest(".flash").remove());
  });
});
