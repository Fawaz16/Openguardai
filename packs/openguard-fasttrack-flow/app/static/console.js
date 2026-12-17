// Development only: fetch a signed identity token from the dev identity provider
// and place it in the form. In production the person's smartcard middleware does this.
document.addEventListener("click", async (event) => {
  const button = event.target.closest(".idp-tap");
  if (!button) return;
  const idp = document.body.dataset.idp;
  const form = button.closest("form");
  const sub = form.querySelector(".idp-sub").value;
  button.disabled = true;
  try {
    const res = await fetch(idp.replace(/\/$/, "") + "/issue", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ sub }),
    });
    if (!res.ok) throw new Error("identity provider said " + res.status);
    form.querySelector("textarea[name=token]").value = (await res.json()).token;
    button.textContent = "Token issued for " + sub;
  } catch (err) {
    button.textContent = "Could not reach the identity provider";
  } finally {
    button.disabled = false;
  }
});
