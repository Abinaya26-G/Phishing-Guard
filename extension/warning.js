
const params = new URLSearchParams(location.search);

const flaggedUrl = params.get("url") || "";

document.querySelector("#url").textContent =
  flaggedUrl || "Unknown URL";

let reasons = [];

try {
  reasons = JSON.parse(params.get("reasons") || "[]");
} catch {
  reasons = [];
}

const reasonList = document.querySelector("#reasons");

reasons.forEach(reason => {
  const li = document.createElement("li");
  li.textContent = reason;
  reasonList.appendChild(li);
});

if (!reasons.length) {
  const li = document.createElement("li");
  li.textContent = "The URL classifier flagged this destination.";
  reasonList.appendChild(li);
}

document.querySelector("#back").addEventListener("click", () => {
  if (history.length > 1) {
    history.back();
  } else {
    location.replace("https://www.google.com/");
  }
});

document.querySelector("#continue").addEventListener("click", () => {
  if (
    confirm(
      "This link was flagged as potentially dangerous. Continue at your own risk?"
    )
  ) {
    location.href = flaggedUrl || "about:blank";
  }
});

document.querySelector("#report").addEventListener("click", async () => {
  const status = document.querySelector("#reportStatus");
  const button = document.querySelector("#report");

  if (!flaggedUrl) {
    status.textContent = "Unable to report: URL is missing.";
    return;
  }

  const reason = prompt(
    "Why do you believe this URL was incorrectly flagged?",
    "I believe this URL is legitimate."
  );

  if (reason === null) return;

  if (reason.trim().length < 3) {
    status.textContent = "Please enter a reason with at least 3 characters.";
    return;
  }

  button.disabled = true;
  status.textContent = "Submitting report...";

  try {
    const result = await chrome.runtime.sendMessage({
      type: "REPORT_FALSE_POSITIVE",
      url: flaggedUrl,
      reason: reason.trim()
    });

    if (!result?.ok) {
      throw new Error(result?.error || "Could not submit report.");
    }

    status.textContent =
      "✓ False-positive report submitted successfully.";

  } catch (error) {
    status.textContent = "Report failed: " + error.message;
    button.disabled = false;
  }
});
