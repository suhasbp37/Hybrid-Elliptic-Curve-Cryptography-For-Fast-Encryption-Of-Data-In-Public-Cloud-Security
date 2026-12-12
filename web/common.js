const EMAIL_REGEX = /^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$/;

function validateEmailField(input, feedbackId, defaultText, forceError) {
  const fb = document.getElementById(feedbackId);
  const val = input.value.trim();
  if (!val) {
    fb.textContent = defaultText;
    fb.className = 'field-hint';
    return false;
  }
  if (EMAIL_REGEX.test(val)) {
    fb.textContent = 'Valid email address format.';
    fb.className = 'field-hint is-ok';
    return true;
  }
  if (forceError) {
    fb.textContent = 'Invalid email format. Use username@mail.com.';
    fb.className = 'field-hint is-err';
  } else {
    fb.textContent = defaultText;
    fb.className = 'field-hint';
  }
  return false;
}

function setStatus(id, cls, msg) {
  const el = document.getElementById(id);
  el.className = 'status ' + cls;
  el.innerHTML = msg;
  el.style.display = 'block';
}

