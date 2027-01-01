// A single plot per page. Only numerical samples and clipped outage windows
// travel with live updates. Keep the SVG, focus, selection and readout in place.
window.plot=(()=>{
 const $=(s,r=document)=>r.querySelector(s)
 const names=['DNS','TCP','TLS','TTFB','Download','Redirects']
 const errors=['','DNS failed','Address blocked','Connection failed','TLS failed','Timeout','Text not found','Invalid response','Redirect refused']
 const duration=n=>n>=1000?(n/1000).toFixed(3).replace(/\.?0+$/,'')+' s':n+' ms'
 const status=n=>n>=100?'HTTP '+n:errors[n]||'Failed'
 const total=row=>row.slice(6).reduce((a,b)=>a+b,0)
 const number=n=>Math.round(n*100)/100
 let data,version,zoom,detail,request,observer,svg,readout,reset,pan,scale,dates,axisTime,axisDay,axisSeconds,active=-1
 let shown=[],drag,paths,marks,grid,labels,selector,line,focus
 const cursor=()=>data?data.Key+':'+data.Rows.at(-1)[0]:''
 function element(tag,parent,attrs={}){
  const node=document.createElementNS('http://www.w3.org/2000/svg',tag)
  for(const key in attrs)node.setAttribute(key,attrs[key])
  parent.append(node)
  return node
 }
 function setup(box){
  observer?.disconnect()
  scale=null
  active=-1
  box.replaceChildren()
  const tools=document.createElement('div')
  tools.className='plot-tools'
  pan=document.createElement('span')
  readout=document.createElement('output')
  reset=document.createElement('button')
  reset.type='button'
  reset.textContent='Reset zoom'
  reset.onclick=()=>{setZoom(null);svg.focus({preventScroll:true})}
  tools.append(pan,readout,reset)
  box.append(tools)
  svg=element('svg',box,{class:'trend interactive',tabindex:0,role:'group','aria-label':'Response time. Drag to zoom, use arrow keys to inspect checks, plus to zoom and Escape to reset.'})
  grid=element('g',svg)
  paths=names.map((_,i)=>element('path',svg,{class:'ph f'+i}))
  line=element('path',svg,{class:'p95'})
  marks=element('path',svg,{class:'out'})
  labels=element('g',svg)
  selector=element('rect',svg,{class:'selection',width:0})
  focus=element('line',svg,{class:'cursor',visibility:'hidden'})
  svg.onpointerdown=e=>{
   if(e.button!==0||!e.isPrimary)return
   drag=position(e)
   svg.setPointerCapture(e.pointerId)
   inspect(drag)
  }
  svg.onpointermove=e=>{
   const px=position(e)
   if(drag==null){inspect(px);return}
   selector.setAttribute('x',Math.min(drag,px))
   selector.setAttribute('width',Math.abs(px-drag))
  }
  svg.onpointerup=e=>{
   if(drag==null)return
   const a=drag,b=position(e)
   stopDrag()
   if(Math.abs(b-a)>5)setZoom([timeAt(Math.min(a,b)),timeAt(Math.max(a,b))])
   else inspect(b)
  }
  svg.onlostpointercapture=svg.onpointercancel=stopDrag
  svg.onkeydown=e=>{
   if(e.key==='Escape'||e.key==='-')setZoom(null)
   else if(e.key==='+'||e.key==='='){
    const mid=active>=0?shown[active][0]:(scale.a+scale.b)/2
    const radius=(scale.b-scale.a)/4
    setZoom([Math.max(scale.a,mid-radius),Math.min(scale.b,mid+radius)])
   }else if(['ArrowLeft','ArrowRight','Home','End'].includes(e.key)&&shown.length){
    const i=e.key==='Home'?0:e.key==='End'||active<0?shown.length-1:active+(e.key==='ArrowRight'?1:-1)
    show(Math.max(0,Math.min(shown.length-1,i)))
   }else return
   e.preventDefault()
  }
  observer=new ResizeObserver(draw)
  observer.observe(svg)
 }
 function stopDrag(){drag=null;selector.setAttribute('width',0)}
 function position(e){return Math.max(0,Math.min(scale.w,e.clientX-svg.getBoundingClientRect().left))}
 function timeAt(px){return scale.a+px/scale.w*(scale.b-scale.a)}
 function x(t){return number(Math.min(scale.w,Math.max(0,(t-scale.a)*scale.w/(scale.b-scale.a))))}
 function clear(){focus.setAttribute('visibility','hidden');active=-1;readout.textContent='';pan.hidden=false}
 function note(text,px){
  pan.hidden=true
  readout.textContent=text
  focus.setAttribute('visibility','visible')
  focus.setAttribute('x1',px);focus.setAttribute('x2',px)
 }
 function date(t){return dates.format(t*1000)}
 function show(i){
  active=i
  const r=shown[i], [start,end,n,failed,at,code]=r
  let text=end?date(start)+' – '+date(Math.min(end,data.Now))+' · '+Math.abs(n)+(Math.abs(n)===1?' check':' checks')+' · '+failed+' failed · '+(n<0?'Legacy p95':data.Label):date(start)
  if(n<0&&!at&&failed!==-n)text+=' only · '+data.Label+' unavailable'
  else if(!at)text+=' · No successful checks'
  else {
   if(end&&at>0)text+=' · '+date(at)
   if(code)text+=' · '+status(code&32767)
   if(code&32768)text+=' · Failed'
   text+=' · '+duration(total(r))+' ('+names.slice(0,r[11]?6:5).map((name,k)=>name+' '+(k===4&&!r[10]?'<1':r[k+6])).join(', ')+' ms)'
  }
  note(text,x(start))
 }
 function inspect(px){
  const t=timeAt(px)
  let lo=0,hi=shown.length
  while(lo<hi){const mid=(lo+hi)>>1;if(shown[mid][0]<=t)lo=mid+1;else hi=mid}
  const i=lo-1,r=shown[i]
  if(r&&t<=endOf(i)&&(!r[1]||r[3]===0)){show(i);return}
  const out=data.Out?.find(([a,b])=>t>=a&&t<=(b||data.Now))
  if(out){
   active=-1
   note('Outage · '+date(out[0])+' – '+(out[1]?date(out[1]):'ongoing')+' · '+status(out[2]&32767),px);return
  }
  if(r&&t<=endOf(i))show(i)
  else if(shown[lo]&&Math.abs(x(shown[lo][0])-px)<3)show(lo)
  else clear()
 }
 function endOf(i){
  const r=shown[i]
  if(r[1])return r[1]
  const next=shown[i+1]?.[0]??data.Now
  return next-r[0]>2*data.Every+120?r[0]+data.Every:next
 }
 async function setZoom(range){
  request?.abort()
  if(range&&range[1]-range[0]<1)return
  zoom=range
  detail=null
  clear()
  draw()
  if(!range||!data.Step||range[0]<data.Now-604800||range[1]-range[0]>86400||shown.some(r=>r[2]<0))return
  const ctrl=request=new AbortController()
  const [ws,id]=data.Key.split('-')
  const url='/w/'+ws+'/monitors/'+id+'?samples=1&from='+Math.floor(range[0])+'&to='+Math.ceil(range[1])
  try{
   const response=await fetch(url,{signal:ctrl.signal})
   if(!response.ok)throw Error()
   const rows=await response.json()
   if(request!==ctrl||ctrl.signal.aborted)return
   detail=rows
   draw()
  }catch{if(!ctrl.signal.aborted)pan.textContent+=' · Individual checks unavailable'}
 }
 function draw(){
  if(!data||!svg.isConnected||drag!=null)return
  const [a,b]=zoom||[data.Now-data.Span,data.Now]
  const w=svg.clientWidth,h=svg.clientHeight-24
  if(!w||h<1)return
  const firstDraw=!scale
  const selected=shown[active]?.[0]
  scale={a,b,w,h}
  svg.closest('.response').classList.toggle('drilled',!!detail)
  reset.hidden=!zoom
  pan.textContent=zoom?date(a)+' – '+date(b)+' · '+(detail||!data.Step?'Every check':data.Label):'Drag to zoom'
  focus.setAttribute('y2',h)
  selector.setAttribute('height',h)
  const rows=detail||data.Rows
  shown=rows.filter((r,i)=>r[0]<=b&&(r[1]||Math.min(rows[i+1]?.[0]??data.Now,r[0]+2*data.Every+120))>=a)
  if(!shown.length)pan.textContent+=' · No checks in this interval'
  // Select the latest check only on load. Live updates can shift row indices.
  const index=firstDraw?shown.length-1:selected==null?-1:shown.findIndex(r=>r[0]===selected)
  if(index>=0)show(index)
  else clear()
  // Preserve the highest whole sample per pixel, never average across a
  // spike. Hit testing still uses all original samples, even on a phone.
  const bins=[]
  let peak=0
  for(let i=0;i<shown.length;i++){
   const r=shown[i]
   if(!r[4]||(r[5]&32768))continue
   const l=x(r[0]),right=x(endOf(i)),v=total(r)
   peak=Math.max(peak,v)
   const prev=bins.at(-1)
   if(prev&&Math.floor(l)===Math.floor(prev.l)){
    if(prev.v<v){prev.r=r;prev.v=v}
    prev.right=Math.max(prev.right,right)
   }else bins.push({l,right,r,v})
  }
  const raw=Math.max(peak/4,1),base=10**Math.floor(Math.log10(raw))
  const tick=[1,1.25,1.5,2,2.5,3,4,5,7.5,10].find(k=>base*k>=raw)*base
  const y=v=>number(h*(1-v/(tick*4)))
  grid.replaceChildren();labels.replaceChildren()
  for(let i=0;i<=4;i++){
   const v=tick*i,py=y(v)
   element('line',grid,{class:i?'gl':'ax',x1:0,x2:w,y1:py,y2:py})
   element('text',labels,{x:-5,y:py+4,'text-anchor':'end'}).textContent=i?duration(v):'0'
  }
  const count=Math.max(2,Math.min(8,Math.floor(w/74)))
  const step=[1,2,5,10,15,30,60,120,300,600,900,1800,3600,7200,10800,14400,21600,43200,86400,172800,432000,864000,1296000,2592000,5184000].find(n=>n>=(b-a)/count)
  const fmt=step>=86400?axisDay:step<60?axisSeconds:axisTime
  for(let t=Math.ceil(a/step)*step;t<b;t+=step){
   const px=x(t)
   if(px<22||px>w-23)continue
   element('text',labels,{x:px,y:h+18,'text-anchor':'middle'}).textContent=fmt.format(t*1000)
  }
  const fills=names.map(()=>[])
  let prev=-1,top=''
  for(const {l,right,r,v} of bins){
   let bottom=0
   for(let j=0;j<6;j++){
    const ms=r[j+6]
    if(!ms)continue
    fills[j].push('M'+l+' '+y(bottom)+'V'+y(bottom+ms)+'H'+right+'V'+y(bottom)+'Z')
    bottom+=ms
   }
   top+=(prev===l?'V':'M'+l+' ')+y(v)+'H'+(right===l?l+1:right)
   prev=right
  }
  paths.forEach((p,i)=>p.setAttribute('d',fills[i].join('')))
  line.setAttribute('d',top)
  let outages=''
  for(const [from,to] of data.Out||[]){
   if(from>b||(to||data.Now)<a)continue
   const left=Math.min(w-3,x(from)),right=Math.max(left+3,x(to||data.Now))
   outages+='M'+left+' 0H'+right+'V'+h+'H'+left+'Z'
  }
  marks.setAttribute('d',outages)
 }
 function update(box,node){
  const source=$('.series',node)
  if(!source){
   box.closest('.response').classList.remove('drilled')
   request?.abort();observer?.disconnect();data=version=zoom=detail=null
   if(node!==box)box.replaceChildren(...node.childNodes)
   return
  }
  if(version===source.dataset.version&&svg?.isConnected)return
  const next=JSON.parse(source.textContent)
  const same=data?.Key===next.Key
  if(next.Cut&&same){
   const first=next.Rows.shift()
   next.Rows=[first,...data.Rows.filter(r=>r[0]>next.First&&r[0]<next.Cut),...next.Rows]
  }
  data=next;version=source.dataset.version
  const formatter=opts=>{
   try{return new Intl.DateTimeFormat('en-GB',{timeZone:data.Zone,...opts})}
   catch{return new Intl.DateTimeFormat('en-GB',{timeZone:'UTC',...opts})}
  }
  axisSeconds=formatter({hour:'2-digit',minute:'2-digit',second:'2-digit'})
  axisTime=formatter({hour:'2-digit',minute:'2-digit'})
  axisDay=formatter({day:'numeric',month:'short'})
  dates=formatter({day:'numeric',month:'short',hour:'2-digit',minute:'2-digit',second:'2-digit',timeZoneName:'short'})
  if(!same||!svg?.isConnected){request?.abort();zoom=detail=drag=null;setup(box)}
  draw()
 }
 const box=$('[data-live=chart]')
 if(box)update(box,box)
 return {update:(box,node)=>{if(node.dataset.live==='chart'){update(box,node);return true}},cursor}
})()
