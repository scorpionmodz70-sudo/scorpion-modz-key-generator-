// Simple frontend logic to call the server
const generateBtn = document.getElementById('generateBtn');
const keyField = document.getElementById('keyField');
const copyBtn = document.getElementById('copyBtn');

generateBtn.addEventListener('click', async () => {
  generateBtn.disabled = true;
  generateBtn.textContent = 'Generating...';
  try {
    const resp = await fetch('/api/generate', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({ type: 'dark', days: 7 })
    });
    const data = await resp.json();
    if (data && data.success) {
      keyField.value = data.key;
    } else {
      keyField.value = 'Error generating key';
    }
  } catch (err) {
    keyField.value = 'Network error';
  } finally {
    generateBtn.disabled = false;
    generateBtn.textContent = 'Generate DARK FF KEY';
  }
});

copyBtn.addEventListener('click', async () => {
  if (!keyField.value) return;
  try {
    await navigator.clipboard.writeText(keyField.value);
    copyBtn.textContent = 'Copied!';
    setTimeout(()=>copyBtn.textContent='Copy Key',1500);
  } catch(e) {
    copyBtn.textContent = 'Copy failed';
    setTimeout(()=>copyBtn.textContent='Copy Key',1500);
  }
});

document.getElementById('tgBtn').href = 'https://t.me/yourchannel';
document.getElementById('ytBtn').href = 'https://www.youtube.com/yourchannel';