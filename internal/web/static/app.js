(()=>{
const d=document,$=(s,r=d)=>r.querySelector(s),all=(s,r=d)=>[...r.querySelectorAll(s)]
const box=d.body.appendChild(d.createElement('dialog')),cur=()=>$('.tile[aria-current]')
d.documentElement.className='js'
if($('#ws'))$('#ws').onchange=e=>e.target.form.submit()
const parse=async r=>new DOMParser().parseFromString(await r.text(),'text/html')
async function show(r){
 if(r.redirected||r.status===204)return location=r.headers.get('Location')||r.url
 const w=$('.win',await parse(r))
 if(!w)throw 0
 box.replaceChildren(w)
 box.ariaLabel=$('h1',w).textContent
 box.showModal();
 ($('[aria-invalid]',w)||$('input:not([type=hidden])',w))?.focus()
}
d.onclick=async e=>{
 const a=e.target.closest('a')
 if(!a||e.ctrlKey||e.shiftKey||e.metaKey||e.altKey)return
 if(a.matches('.tile')&&$('.hd')){e.preventDefault();return live(a)}
 if('close'in a.dataset&&box.open){e.preventDefault();box.close()}
 if('dialog'in a.dataset){
  e.preventDefault()
  try{await show(await fetch(a.href))}catch{location=a.href}
 }
}
box.onsubmit=async e=>{
 e.preventDefault()
 const f=e.target,b=e.submitter
 b.disabled=true
 try{await show(await fetch(f.action,{method:'POST',headers:{'X-Dialog':1},body:new URLSearchParams(new FormData(f))}))}
 catch{b.disabled=false;b.textContent='Try again'}
}
const q=$('[name=q]'),apply=()=>{for(const t of all('.tile'))t.hidden=!t.title.toLowerCase().includes(q.value.toLowerCase().trim())}
if(q)q.oninput=apply
let key='',load
async function live(a){
 if(box.open||d.hidden||!a&&load)return
 load?.abort()
 const j=load=new AbortController(),url=(a||cur()||location).href
 try{
  const r=await fetch(url,{headers:{'X-Live':a?'switch':key||'-','X-Chart':a?'':window.plot?.cursor()||''},signal:j.signal})
  if(r.redirected||r.status===404)return location.reload()
  const next=r.headers.get('X-Live')
  if(!r.ok||!next)throw 0
  const doc=r.status===204?null:await parse(r)
  if(j!==load||box.open)return
  if(a){
   if(cur())cur().ariaCurrent=null
   a.ariaCurrent='true'
   history.pushState(null,'',url)
   $('.main').scrollTop=0
   $('.top-note')?.remove()
  }
  if(doc)for(const n of all('[data-live]',doc)){
   const old=$('[data-live='+n.dataset.live+']')
   if(!old||old.isEqualNode(n)||window.plot?.update(old,n))continue
   for(const x of all('[data-d]',n))x.open=!!$('[data-d='+x.dataset.d+'][open]')
   const sel='a,button,summary',i=all(sel,old).indexOf(d.activeElement)
   old.replaceChildren(...n.childNodes)
   all(sel,old)[i]?.focus({preventScroll:true})
  }
  if(q)apply()
  key=next
  d.title=$('h1').textContent+' - HTTP monitor'
 }catch{
  if(j!==load)return
  if(a)location=url
  else{key='';$('#upd').textContent='Refresh failed'}
 }finally{if(j===load)load=null}
}
if($('main [data-live]')){
 cur()?.scrollIntoView({block:'nearest'})
 setInterval(()=>live(),15000)
 d.onvisibilitychange=()=>live()
 onpopstate=()=>location.reload()
}
if(q)q.closest('.rail').onkeydown=e=>{
 const t=all('.tile:not([hidden])'),i=t.indexOf(e.target),s={ArrowDown:1,ArrowUp:-1}[e.key]
 if(s&&i>=0){e.preventDefault();t[i+s]?.focus()}
}
})()
