
const ids = ["apiBase", "apiKey"];

async function loadSettings() {
  const settings = await chrome.storage.sync.get(ids);

  document.getElementById("apiBase").value =
    settings.apiBase || "";

  document.getElementById("apiKey").value =
    settings.apiKey || "";
}

document.getElementById("save").addEventListener("click", async () => {
  const apiBase = document.getElementById("apiBase").value.trim();
  const apiKey = document.getElementById("apiKey").value.trim();
  const status = document.getElementById("status");

  try {
    const parsed = new URL(apiBase);

    if (!["http:", "https:"].includes(parsed.protocol)) {
      throw new Error("Only HTTP or HTTPS URLs are allowed.");
    }

    if (!parsed.hostname || parsed.username || parsed.password) {
      throw new Error("Enter a valid API URL.");
    }

    if (parsed.search || parsed.hash) {
      throw new Error("API URL must not contain query parameters or fragments.");
    }

    if (!apiKey) {
      throw new Error("Please enter your API key.");
    }

    await chrome.storage.sync.set({
      apiBase: apiBase.replace(/\/+$/, ""),
      apiKey: apiKey
    });

    status.textContent = "Settings saved successfully.";
  } catch (error) {
    status.textContent = error.message;
  }
});

loadSettings().catch(() => {
  document.getElementById("status").textContent =
    "Could not load settings.";
});
