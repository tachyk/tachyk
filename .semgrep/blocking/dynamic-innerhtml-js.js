function badRender(el, userText) {
  // ruleid: tachyk-no-dynamic-innerhtml
  el.innerHTML = userText;
  // ruleid: tachyk-no-dynamic-innerhtml
  el.innerHTML += "<span>" + userText + "</span>";
}

function goodRender(el, userText) {
  // ok: tachyk-no-dynamic-innerhtml
  el.textContent = userText;
  // ok: tachyk-no-dynamic-innerhtml
  el.innerHTML = "";
}
