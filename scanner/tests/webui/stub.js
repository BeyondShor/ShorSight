const SINK = [];
function makeEl(tag='div'){
  const e = {tagName:tag, children:[], style:{cssText:''}, dataset:{}, value:'', checked:false,
    disabled:false, textContent:'null',
    classList:{add(){},remove(){},contains(){return false;},toggle(){}},
    _html:'', get innerHTML(){return this._html;}, set innerHTML(v){this._html=String(v); SINK.push(String(v));},
    appendChild(c){this.children.push(c); return c;},
    querySelector(){return makeEl();}, querySelectorAll(){return [];},
    addEventListener(){}, removeEventListener(){},
    getBoundingClientRect(){return {top:0,left:0,width:0,height:0,bottom:0,right:0};},
    setAttribute(){}, getAttribute(){return null;}, remove(){}, focus(){}, click(){},
    insertAdjacentHTML(_p,v){SINK.push(String(v));}, closest(){return null;}, contains(){return false;}, onclick:null};
  return e;
}
globalThis.document = {createElement:makeEl, body:makeEl('body'),
  documentElement:{clientWidth:1200,clientHeight:800,dataset:{}},
  querySelector:()=>makeEl(), querySelectorAll:()=>[], getElementById:()=>makeEl(),
  addEventListener(){}, activeElement:null};
globalThis.window = {addEventListener(){}, __SERVE__:false, location:{href:''}};
globalThis.navigator = {clipboard:{writeText(){}}};
globalThis.fetch = () => Promise.resolve({json:()=>Promise.resolve({}), ok:true});
globalThis.SINK = SINK;
globalThis.addEventListener = () => {};
globalThis.removeEventListener = () => {};
globalThis.setTimeout = globalThis.setTimeout || (f => f());
globalThis.alert = () => {};
globalThis.confirm = () => true;
globalThis.Blob = class { constructor(p){ this.parts = p; } };
globalThis.URL = { createObjectURL: () => 'blob:x', revokeObjectURL(){} };
