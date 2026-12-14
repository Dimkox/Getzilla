'use strict';
(() => {
  const menus = document.querySelectorAll('.dropdown');
  for (const menu of menus) {
    document.addEventListener('click', event => {
      if (!menu.open) return;
      if (!menu.contains(event.target) || event.target.closest('a')) menu.open = false;
    });
    document.addEventListener('focusin', event => {
      if (menu.open && !menu.contains(event.target)) menu.open = false;
    });
    menu.addEventListener('keydown', event => {
      if (event.key === 'Escape') {
        menu.open = false;
        menu.querySelector('summary').focus();
      }
    });
  }

  function switcher(wrapper, key) {
    const group = document.querySelector(wrapper);
    if (!group) return;
    const buttons = Array.from(group.querySelectorAll('button[data-' + key + ']'));
    function activate(current) {
      for (const b of buttons) {
        b.setAttribute('aria-pressed', b === current ? 'true' : 'false');
        document.getElementById(b.dataset[key]).hidden = b !== current;
      }
    }
    for (const b of buttons) b.addEventListener('click', () => activate(b));
    activate(buttons[0]);
    group.hidden = false;
  }
  switcher('.switch','choice');
  switcher('.os-switch','os');

  const copy = document.querySelector('.copy');
  if (copy) {
    const label = copy.querySelector('span');
    const status = document.querySelector('#copied');
    let timer;
    copy.addEventListener('click', async () => {
      const code = document.querySelector('.command:not([hidden]) code');
      try {
        await navigator.clipboard.writeText(code.textContent);
        label.textContent = 'Copied';
        status.textContent = 'Command copied to clipboard.';
      } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        label.textContent = 'Selected';
        status.textContent = 'Command selected. Use your system copy shortcut.';
      }
      clearTimeout(timer);
      timer = setTimeout(() => { label.textContent = 'Copy'; status.textContent = ''; }, 2300);
    });
  }
})();
