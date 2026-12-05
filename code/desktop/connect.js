document.getElementById("f").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = document.getElementById("err");
  err.textContent = "";
  const res = await window.orionDesktop.saveServer(document.getElementById("addr").value);
  if (!res.ok) err.textContent = res.error;
});
