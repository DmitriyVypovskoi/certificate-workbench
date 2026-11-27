import {useEffect,useMemo,useRef,useState} from 'react';
import {Download,ShieldCheck,Square,Settings2} from 'lucide-react';
import {backend} from './api';
import type {CertRef,State,Evidence,NetworkInput,NetworkPreview,NetworkResult,NetworkSettings} from './api';
const key=(r:CertRef)=>r.source+':'+r.index;
const timestamp=(s:string)=>s&&!s.startsWith('0001-')?s.replace('T',' ').replace('Z',' UTC'):'Not supplied';

function currentEvidence(status: string, detail: string, evidence: Evidence, now: number) {
 if ((status === 'good' || status === 'revoked') && !(Date.parse(evidence.expiresAt) > now)) {
  return {status: 'unknown', detail: 'Evidence expired since this check. Run the check again.'};
 }
 return {status, detail};
}

export default function NetworkPane({state,hidden,onState,initialRef,requestToken=0}:{state:State;hidden:boolean;onState:(s:State)=>void;initialRef:CertRef|null;requestToken?:number}){
 const all=useMemo(()=>state.sources.flatMap(s=>s.certificates.map((c,i)=>({id:s.id+':'+i,ref:{source:s.id,index:i},label:(c.commonName||c.subject)+' · '+s.name,cert:c}))),[state.sources]);
 const[cacheNotice,setCacheNotice]=useState('');const[clock,setClock]=useState(Date.now());
 const[certificate,setCertificate]=useState('');const[issuer,setIssuer]=useState('');const[kind,setKind]=useState('ocsp');const[method,setMethod]=useState('POST');const[refresh,setRefresh]=useState(false);const[selected,setSelected]=useState<number[]>([]);
 const [loadedPreview, setPreview] = useState<{key: string; value: NetworkPreview} | null>(null);
 const [loadedResult, setResult] = useState<{key: string; value: NetworkResult} | null>(null);
 const[settings,setSettings]=useState<NetworkSettings>({ask:true,running:false});const[busy,setBusy]=useState(false);const[planning,setPlanning]=useState(false);const[error,setError]=useState('');const previewSignature=useRef('');const revision=useRef(0);
 const active = all.find(c => c.id === certificate) || all.find(c => initialRef && c.id === key(initialRef)) || all[0];
 const selectedIssuer = all.find(c => c.id === issuer);
 // A saved filename and its certificate indexes remain stable on overwrite.
 const checkKey = JSON.stringify([state.workspace, active?.id, active?.cert.id, issuer, selectedIssuer?.cert.id, kind, method]);
 const preview = loadedPreview?.key === checkKey ? loadedPreview.value : null;
 const result = loadedResult?.key === checkKey ? loadedResult.value : null;
 useEffect(()=>{if(requestToken){setCertificate(initialRef?key(initialRef):'');setIssuer('');setKind('ocsp')}},[requestToken]);
 useEffect(()=>{setClock(Date.now());if(!result||hidden)return;const timer=window.setInterval(()=>setClock(Date.now()),30000);return()=>window.clearInterval(timer)},[result,hidden]);
 function invalidate(){revision.current++;setResult(null);setError('')}
 function input():NetworkInput{return {certificate:active?.ref||{source:'',index:0},issuer:selectedIssuer?.ref||{source:'',index:0},kind,method,selected,refresh}}
 useEffect(()=>{setCertificate('');setIssuer('');setPreview(null);setSelected([]);invalidate()},[state.workspace]);
 useEffect(()=>{if(!hidden)backend().NetworkPreferences().then(setSettings).catch(e=>setError(String(e)))},[hidden]);
 useEffect(() => {
  if (hidden || !active) return;
  let cancelled = false;
  setPlanning(true);
  setPreview(null);
  backend().PreviewNetwork(input()).then(p => {
   if (cancelled) return;
   setPreview({key: checkKey, value: p});
   if (previewSignature.current !== checkKey) {
    previewSignature.current = checkKey;
    setSelected(p.endpoints.filter(e => !e.error).slice(0, 16).map(e => e.index));
   }
   if (kind !== 'aia' && p.issuerOptions.length && !p.issuerOptions.some(r => key(r) === issuer)) {
    setIssuer(key(p.issuerOptions[0]));
   }
  }).catch(e => {
   if (!cancelled) setError(String(e));
  }).finally(() => {
   if (!cancelled) setPlanning(false);
  });
  return () => { cancelled = true; };
 }, [hidden, checkKey]);
 useEffect(() => { invalidate(); }, [checkKey]);

 async function run() {
  if (!active) return;
  const version = ++revision.current;
  setBusy(true);
  setError('');
  setResult(null);
  try {
   const r = await backend().RunNetwork(input());
   onState(r.state);
   if (revision.current === version) {
    setClock(Date.now());
    setResult({key: checkKey, value: r});
   }
  } catch (e) {
   if (revision.current === version) setError(String(e));
  } finally {
   setBusy(false);
   setSettings(s => ({...s, running: false}));
  }
 }
 async function configure(ask:boolean){setError('');try{setSettings(await backend().SetNetworkConfirmations(ask))}catch(e){setError(String(e))}}
 const combined = result?.crl
  ? {...result.crl, ...currentEvidence(result.crl.status, result.crl.detail, result.crl, clock)}
  : null;
 const items = result?.items.map(item => ({
  ...item, ...currentEvidence(item.status, item.detail, item.evidence, clock),
 })) ?? [];
 if(hidden)return null;return <div className="network-pane"><div className="request-intro"><div><h2>AIA & revocation</h2><p className="muted">Fetch issuer certificates or authenticate OCSP / CRL evidence for one certificate.</p></div><span className="badge neutral">Chain trust remains a separate check</span></div>
 <section className="request-card network-settings"><h3><Settings2 size={15}/> Network settings</h3><label className="check-label"><input type="checkbox" checked={settings.ask} disabled={busy||settings.running} onChange={e=>configure(e.target.checked)}/>Ask before network requests</label><p className="small muted">On by default. Disabling requires a system dialog and lasts until the app closes. No background polling. Static system proxies are supported; PAC/WPAD and automatic authentication report an error.</p><button disabled={busy||settings.running||!state.workspace} onClick={async()=>{try{setCacheNotice(await backend().ClearNetworkCache())}catch(e){setError(String(e))}}}>Clear downloaded cache</button>{cacheNotice&&<p className="small" role="status">{cacheNotice}</p>}</section>
 {error&&<p className="banner error" role="alert">{error}</p>}
 {!all.length?<div className="empty"><h2>Import a certificate first</h2><p>Its AIA, OCSP and CRL URLs will appear here. Importing alone never starts a request.</p></div>:<><section className="request-card"><div className="subject-grid"><label className="form-label">Certificate to check<select value={active?.id||''} disabled={busy} onChange={e=>{invalidate();setCertificate(e.target.value);setIssuer('')}}>{all.map(c=><option key={c.id} value={c.id}>{c.label}</option>)}</select></label><label className="form-label">Operation<select value={kind} disabled={busy} onChange={e=>{invalidate();setKind(e.target.value)}}><option value="aia">AIA · fetch issuer certificates</option><option value="ocsp">OCSP · check revocation</option><option value="crl">CRL · check revocation</option></select></label>{kind!=='aia'&&<label className="form-label">Issuer certificate<select value={issuer} disabled={busy} onChange={e=>{invalidate();setIssuer(e.target.value)}}><option value="">Import or fetch the issuer first…</option>{all.map(c=><option key={c.id} value={c.id}>{c.label}</option>)}</select></label>}{kind==='ocsp'&&<label className="form-label">OCSP method<select value={method} disabled={busy} onChange={e=>{invalidate();setMethod(e.target.value)}}><option>POST</option><option>GET</option></select></label>}</div><p className="small muted">{kind==='crl'&&'Full and delta lists are combined across reason partitions. For an indirect CRL, import its signer certificate (directly issued by the selected issuer); its revocation evidence is required too. '}A matching issuer is required for OCSP/CRL signature verification. AIA imports only certificates that verify the selected certificate's issuer signature, without trusting them as roots.</p></section>
 <section className="request-card"><h3>Destinations · local preview</h3><p className="small muted">This list does not resolve DNS or connect. Select up to 16 addresses. A fresh valid cache entry avoids the request; cached evidence is checked again. Redirects require a new decision while confirmations are enabled. CRL checks may discover additional delta or signer-CRL addresses; these are presented for approval too.</p>{planning&&<p role="status">Preparing destination list…</p>}{preview?.error&&<p className="form-error">{preview.error}</p>}{preview&&!preview.endpoints.length&&<p className="muted">No {kind.toUpperCase()} URLs in this certificate.</p>}
 {preview?.endpoints.map(ep=><div className="network-endpoint" key={ep.index}><label className="check-label"><input type="checkbox" aria-label={`Use destination ${ep.index+1}`} disabled={busy||!!ep.error} checked={selected.includes(ep.index)} onChange={e=>{invalidate();setSelected(e.target.checked?[...selected,ep.index]:selected.filter(v=>v!==ep.index))}}/><strong>{ep.error?'Blocked':ep.plan.method} · {kind.toUpperCase()}</strong></label><code>{ep.plan.url||ep.url}</code>{ep.error?<p className="form-error">{ep.error}</p>:<><p className="small muted">{ep.plan.host}:{ep.plan.port} · {ep.plan.address}</p><p className="small muted">{ep.plan.data}</p>{ep.plan.bodyBytes>0&&<details><summary>Request body identity</summary><code>{ep.plan.bodyBytes} bytes · SHA-256 {ep.plan.bodyHash}</code></details>}</>}</div>)}
 <label className="check-label"><input type="checkbox" disabled={busy} checked={refresh} onChange={e=>{invalidate();setRefresh(e.target.checked)}}/>Refresh from network · bypass cache</label><div className="inline-controls"><button className="primary" disabled={busy||planning||!preview||!!preview.error||!selected.length||selected.length>16||settings.running} onClick={run}>{kind==='aia'?<Download size={16}/>:<ShieldCheck size={16}/>} {kind==='aia'?'Fetch selected issuers':'Check selected endpoints'}</button>{busy&&<button onClick={()=>backend().CancelNetwork().catch(e=>setError(String(e)))}><Square size={14}/>Cancel request</button>}</div>{busy&&<p className="muted" role="status">Waiting for approval or downloading and verifying evidence…</p>}</section>
 {result&&<section className="network-results"><h3>Results · {timestamp(result.checkedAt)}</h3>{combined&&<article className="request-card" aria-label="Combined CRL result"><h3>Combined CRL result</h3><span className={'badge '+(combined.status==='revoked'?'revoked':combined.status==='good'?'':'amber')}>{combined.status==='good'?'Not revoked · all reasons covered':combined.status==='revoked'?'Revoked':'Unknown · incomplete evidence'}</span><p>{combined.detail}</p><p className="small muted">Evidence expires: {timestamp(combined.expiresAt)}</p>{combined.status==='revoked'&&<p>Revoked at: {timestamp(combined.revokedAt)} · reason {combined.reason}</p>}</article>}{items.some(r=>r.status==='revoked')&&<p className="banner error" role="alert">At least one authenticated response reports this certificate as revoked.</p>}<p className="small muted">Certificate SHA-256: {result.certificateID}</p>{items.map((r,i)=><article className="request-card" key={i}><div className="status-row compact"><span className={'badge '+(r.status==='revoked'?'revoked':r.status==='good'||r.status==='issuer-found'?'':'amber')}>{r.status==='good'?'Not revoked · verified evidence':r.status==='issuer-found'?'Issuer found':r.status==='component'?'Authenticated CRL component':r.status}</span><span className="badge neutral">{r.fromCache?'Local cache · revalidated':!r.fetchedAt||r.fetchedAt.startsWith('0001-')?'No response':'Network response'}</span></div><code className="network-result-url">{r.url}</code>{r.finalURL&&r.finalURL!==r.url&&<p className="small muted">Final URL: {r.finalURL}</p>}<p>{r.detail}</p>{r.route&&<p className="small muted">{r.route}</p>}<dl className="fields"><div><dt>Fetched at</dt><dd>{timestamp(r.fetchedAt)}</dd></div>{result.kind!=='aia'&&<><div><dt>This update</dt><dd>{timestamp(r.evidence.thisUpdate)}</dd></div><div><dt>Next update</dt><dd>{timestamp(r.evidence.nextUpdate)}</dd></div><div><dt>Evidence expires</dt><dd>{timestamp(r.evidence.expiresAt)}</dd></div>{r.status==='revoked'&&<div><dt>Revoked at · reason</dt><dd>{timestamp(r.evidence.revokedAt)} · {r.evidence.reason}</dd></div>}</>}</dl>{r.added>0&&<p className="small muted">{r.added} matching issuer certificate(s). See Certificates → Inspect to save the imported PEM.</p>}</article>)}{result.warnings.map((w,i)=><p className="banner error" key={i}>{w}</p>)}<p className="small muted">A good result does not establish certificate validity or chain trust. Incomplete reason coverage, missing or incompatible delta lists, unestablished signer revocation, expired evidence and unsupported constraints remain unknown.</p></section>}
 </>}
 </div>
}
