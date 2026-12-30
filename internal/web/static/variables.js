(()=>{
 const d=document
 function reveal({ws,item,reveal:kind,header=''}) {
  const box=d.createElement('dialog')
  box.className='reveal'
  box.setAttribute('aria-label','Reveal stored value')
  box.innerHTML='<section class="win"><h1>Reveal stored value</h1><form method="dialog" autocomplete="off"><div class="body"><label class="f">Reveal key<input type="password" autocomplete="new-password" required></label><small role="status">The value will hide after 30 seconds.</small><textarea aria-label="Stored value" readonly hidden></textarea></div><div class="end"><button type="button">Close</button><button class="go">Reveal</button></div></form></section>'
  const field=box.querySelector('input'),out=box.querySelector('textarea'),msg=box.querySelector('small'),go=box.querySelector('.go')
  const ctrl=new AbortController()
  let timer
  function close(){
   ctrl.abort();clearTimeout(timer)
   field.value=out.value=''
   box.close();box.remove()
   d.removeEventListener('visibilitychange',hide)
   window.removeEventListener('pagehide',close)
  }
  function hide(){if(d.hidden)close()}
  box.querySelector('button').onclick=close
  box.oncancel=e=>{e.preventDefault();close()}
  d.addEventListener('visibilitychange',hide)
  window.addEventListener('pagehide',close)
  box.querySelector('form').onsubmit=async e=>{
   e.preventDefault()
   go.disabled=true
   const body=new URLSearchParams({item,kind,header,key:field.value})
   field.value=''
   try{
    const response=await fetch('/w/'+ws+'/reveal',{method:'POST',body,signal:ctrl.signal,redirect:'error',cache:'no-store'})
    if(!response.ok||!response.headers.get('content-type')?.startsWith('text/plain')){
     msg.textContent=response.status===429?'Too many attempts. Try again in 15 minutes.':'Check your reveal key and access.'
     field.focus();return
    }
    const value=await response.text()
    if(ctrl.signal.aborted)return
    out.value=value;out.hidden=false;go.hidden=true;field.parentElement.hidden=true
    msg.textContent='This value will hide after 30 seconds.'
    timer=setTimeout(close,30000)
    out.focus()
   }catch{msg.textContent='Could not reveal this value. Check your session.'}
   finally{go.disabled=false}
  }
  d.body.append(box);box.showModal();field.focus()
 }
 d.addEventListener('click',async e=>{
  const b=e.target.closest('button')
  if(!b)return
  if(b.dataset.reveal)reveal(b.dataset)
  if(b.dataset.copy){
   const text='{{'+b.dataset.copy+'}}'
   try{await navigator.clipboard.writeText(text);b.textContent='Copied'}
   catch{b.textContent=text}
   setTimeout(()=>b.textContent='Copy reference',2000)
  }
 })
 d.addEventListener('change',e=>{
  if(e.target.matches('[name=remove_body]')&&e.target.checked)e.target.form.elements.body.value=''
  if(e.target.matches('.variable-form [name=secret]'))e.target.form.elements.value.type=e.target.checked?'password':'text'
 })
 let menu,index,input
 function clear(){menu?.remove();menu=null;input=null}
 function highlight(){
  Array.from(menu.children).forEach((b,i)=>b.classList.toggle('active',i===index))
  menu.children[index].scrollIntoView({block:'nearest'})
 }
 d.addEventListener('input',e=>{
  clear()
  const f=e.target
  if(!f.matches('[name=url],[name=body],[name=hv],[name=token],[name=chat]'))return
  const end=f.selectionStart,part=f.value.slice(0,end).match(/\{\{(\w*)$/)
  if(!part)return
  const names=Array.from(f.form.querySelectorAll('.references option'),o=>o.value).filter(n=>n.toLowerCase().startsWith(part[1].toLowerCase()))
  if(!names.length)return
  input=f;index=0
  menu=d.createElement('div');menu.className='suggest'
  for(const name of names){
   const b=d.createElement('button')
   b.type='button';b.textContent='{{'+name+'}}'
   b.onmousedown=e=>e.preventDefault()
   b.onclick=()=>{
    f.setRangeText(b.textContent,end-part[0].length,end,'end')
    if(f.type==='password'&&f.value===b.textContent)f.type='text'
    f.focus();clear()
   }
   menu.append(b)
  }
  f.closest('.row,.f,textarea').after(menu);highlight()
 })
 d.addEventListener('focusout',e=>{if(e.target===input&&!menu?.contains(e.relatedTarget))clear()})
 d.addEventListener('keydown',e=>{
  if(!menu||e.target!==input)return
  if(e.key==='Escape'){clear();e.preventDefault();return}
  if(e.key==='Enter'||e.key==='Tab'){e.preventDefault();menu.children[index].click();return}
  if(['ArrowDown','ArrowUp'].includes(e.key)){
   e.preventDefault();index=(index+(e.key==='ArrowDown'?1:-1)+menu.children.length)%menu.children.length;highlight()
  }
 })
})()
