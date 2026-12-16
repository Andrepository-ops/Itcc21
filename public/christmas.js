// Christmas greeting screen. Call showChristmas() after a successful login.
(() => {
  const css = `
  #xmas{position:fixed;inset:0;z-index:9999;display:none;place-items:center;background:#06182f}
  #xmas.on{display:grid}
  #xmas .stage{position:relative;width:min(100vw,141.49vh);aspect-ratio:1920/1357}
  #xmas img{width:100%;height:100%;display:block}
  #xmas i{position:absolute;border-radius:50%;background:#fff;box-shadow:0 0 6px 2px #bfe0ff;animation:twinkle ease-in-out infinite}
  @keyframes twinkle{0%,100%{opacity:0;transform:scale(.3)}50%{opacity:1;transform:scale(1)}}
  #xmas button{position:absolute;left:84.7%;top:94.6%;width:14.3%;height:4%;opacity:0;cursor:pointer}
  #xmas button:focus-visible{opacity:1;background:transparent;border:2px solid #fff}`;
  document.head.insertAdjacentHTML('beforeend', `<style>${css}</style>`);

  const box = document.createElement('div');
  box.id = 'xmas';
  box.innerHTML = '<div class="stage"><img src="christmas.jpg" alt="Merry Christmas! Best Wishes!"><button aria-label="Sign out">Sign out</button></div>';
  document.body.appendChild(box);

  const stage = box.querySelector('.stage');
  for (let n = 0; n < 90; n++) {
    const s = document.createElement('i');
    const size = 1 + Math.random() * 3;
    s.style.cssText = `left:${Math.random()*99}%;top:${Math.random()*55}%;width:${size}px;height:${size}px;animation-duration:${1.5+Math.random()*3}s;animation-delay:-${Math.random()*4}s`;
    stage.appendChild(s);
  }

  const music = new Audio('music.mp3');
  music.loop = true;
  const play = () => music.play().catch(() => {});
  // If the browser blocks autoplay, the first tap starts the music
  box.addEventListener('click', e => { if (!e.target.closest('button')) play(); });

  window.showChristmas = () => { box.classList.add('on'); play(); };
  window.hideChristmas = () => { box.classList.remove('on'); music.pause(); music.currentTime = 0; };
  box.querySelector('button').onclick = () => {
    hideChristmas();
    document.dispatchEvent(new Event('xmas-signout'));
  };
})();
