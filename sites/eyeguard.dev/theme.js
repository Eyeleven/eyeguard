// Set the palette before the stylesheet loads. Each origin remembers its own choice.
(() => {
  const key='eyeleven:theme';
  const root=document.documentElement;
  function apply(value) {
    const dark=value==='dark';
    root.dataset.theme=dark?'dark':'light';
    document.querySelector('meta[name="theme-color"]').content=dark?'#0d1014':'#ffffff';
    const button=document.querySelector('.theme-toggle');
    if(button){
      button.title=dark?'Switch to light theme':'Switch to dark theme';
      button.setAttribute('aria-checked',String(dark));
    }
  }
  let saved;
  try {
    saved=localStorage.getItem(key);
    if(!saved&&localStorage.getItem('eyetools:dark')==='true')saved='dark';
  }catch{}
  apply(saved);
  document.addEventListener('DOMContentLoaded',()=>apply(root.dataset.theme));
  document.addEventListener('click',event=>{
    if(!event.target.closest('.theme-toggle'))return;
    apply(root.dataset.theme==='dark'?'light':'dark');
    try {localStorage.setItem(key,root.dataset.theme);}catch{}
  });
  window.addEventListener('storage',event=>{
    if(event.key===key)apply(event.newValue);
  });
})();
