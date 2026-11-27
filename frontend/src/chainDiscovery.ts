import type {Backend,ChainCert,ChainConfig,Candidate,NetworkInput,State,SystemTrustView} from './api';
export function certificatePool(state:State,extra:ChainCert[],system:SystemTrustView|null):ChainCert[]{
 const pool=new Map<string,ChainCert>();
 for(const source of state.sources)for(const c of source.certificates)pool.set(c.id.toLowerCase(),{id:c.id.toLowerCase(),subject:c.subject,issuer:c.issuer,pem:c.pem,origin:source.name});
 for(const c of [...extra,...(system?.certificates||[])])if(!pool.has(c.id.toLowerCase()))pool.set(c.id.toLowerCase(),{...c,id:c.id.toLowerCase()});
 return [...pool.values()];
}
export function chainConfig(base:ChainConfig,pool:ChainCert[],system:SystemTrustView|null):ChainConfig{
 const needed=new Set([...base.path,...base.anchors]);
 return {...base,certificates:pool.filter(c=>!(base.useSystem&&system?.status==='available'&&['System snapshot','Local certificate store'].includes(c.origin))||needed.has(c.id)).map(c=>c.pem)};
}
// Network access stays in RunNetwork: native approvals, redirect checks, cache and
// issuer signature checks are shared with the standalone AIA tool.
export async function discoverChain(api:Backend,base:ChainConfig,leaf:string,initial:State,extra:ChainCert[],system:SystemTrustView|null,online:boolean,stopped:()=>boolean,publish:(state:State,pool:ChainCert[],variants:Candidate[])=>void,log:(text:string)=>void){
 let state=initial,pool=certificatePool(state,extra,system),variants:Candidate[]=[];
 const visited=new Set<string>();let requests=0;
 const anchors=new Set([...base.anchors,...(base.useSystem&&system?.status==='available'?system.anchors:[])]);
 async function local(){
  variants=await api.BuildChainCandidates(chainConfig(base,pool,system),leaf);
  if(!stopped())publish(state,pool,variants);
 }
 await local();
 if(!online||stopped())return;
 while(visited.size<16&&!stopped()){
  const ids=[...new Set(variants.flatMap(c=>c.path))];
  const id=ids.find(id=>!visited.has(id)&&!anchors.has(id));
  if(!id)return;
  visited.add(id);const cert=pool.find(c=>c.id===id);if(!cert)continue;
  const input:NetworkInput={certificate:{source:'',index:0},issuer:{source:'',index:0},chainCertificate:cert.pem,kind:'aia',method:'GET',selected:[],refresh:false};
  const preview=await api.PreviewNetwork(input);if(stopped())return;
  for(const endpoint of preview.endpoints)if(endpoint.error)log(`${cert.subject}: ${endpoint.url} — ${endpoint.error}`);
  const valid=preview.endpoints.filter(e=>!e.error);
  if(valid.length===0)continue;
  if(requests>=32){log('AIA search limit reached (32 destinations). The partial chain is kept.');return}
  const selected=valid.slice(0,Math.min(16,32-requests)).map(e=>e.index);
  if(selected.length<valid.length)log('Some AIA destinations were omitted by the search limit. Use AIA & revocation to select them individually.');
  requests+=selected.length;
  log(`Looking for the issuer of ${cert.subject}…`);
  const response=await api.RunNetwork({...input,selected});
  // Keep successfully imported issuers even when the user stops the next level.
  state=response.state;pool=certificatePool(state,extra,system);
  for(const item of response.items)log(`${item.fromCache?'Cache':'AIA'} · ${item.url} · ${item.detail}`);
  for(const warning of response.warnings)log(warning);
  if(stopped()){publish(state,pool,variants);return}
  await local();
  if(response.items.some(i=>i.status==='not-checked')){log('AIA search stopped after a declined or cancelled request. The local chain is kept.');return}
 }
 if(visited.size>=16)log('AIA search limit reached (16 certificates). The current chain is kept.');
}
