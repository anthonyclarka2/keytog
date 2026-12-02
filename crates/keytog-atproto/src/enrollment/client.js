"use strict";

const form = document.querySelector("#enrollment");
const fileInput = document.querySelector("#request");
const submit = form.querySelector("button");
const status = document.querySelector("#status");

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = fileInput.files[0];
  if (!file || file.size > 16 * 1024) {
    status.textContent = "Choose a signed request file no larger than 16 KiB.";
    return;
  }

  submit.disabled = true;
  status.textContent = "Starting sign-in…";
  try {
    const response = await fetch("/enrollment/begin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: await file.text(),
    });
    if (response.status === 409) {
      status.textContent = "This request is for another vault or an outdated revision.";
      return;
    }
    if (!response.ok) {
      status.textContent = "Sign-in could not start. Check the request or try again.";
      return;
    }

    const { authorizationUrl } = await response.json();
    window.location.assign(authorizationUrl);
  } catch {
    status.textContent = "The authority could not be reached. Try again.";
  } finally {
    submit.disabled = false;
  }
});
