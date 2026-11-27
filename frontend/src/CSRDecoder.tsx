import {useEffect,useState} from 'react';
import {FileSearch,Upload} from 'lucide-react';
import {backend} from './api';
import type {DecodedCSR,Field} from './api';
function Fields({values}:{values:Field[]}){return <dl className="fields">{values.map((v,i)=><div key={i}><dt>{v.name}</dt><dd>{v.value||'Empty'}</dd></div>)}</dl>}
export default function CSRDecoder({hidden,seed}:{hidden:boolean;seed:{text:string;token:number}|null}){
 const [text,setText]=useState('');const [result,setResult]=useState<DecodedCSR|null>(null);const [busy,setBusy]=useState(false);const [error,setError]=useState('');const [filter,setFilter]=useState('');const [limit,setLimit]=useState(100);
 async function run(fn:()=>Promise<DecodedCSR|null>){setBusy(true);setError('');try{const next=await fn();if(next){setResult(next);setText(next.pem);setFilter('');setLimit(100)}}catch(e){setResult(null);setError(String(e))}finally{setBusy(false)}}
 useEffect(()=>{if(seed){setText(seed.text);void run(()=>backend().DecodeCSR(seed.text))}},[seed]);
 const names=result?.san.filter(s=>(s.name+' '+s.value).toLowerCase().includes(filter.toLowerCase()))||[];
 return <div className="csr-decoder" hidden={hidden}>
 <div className="request-intro"><div><h2>Decode a certificate request</h2><p className="muted">Inspect PKCS#10 from PEM text or a PEM/DER file. No workspace or private key required.</p></div><button disabled={busy} onClick={()=>void run(()=>backend().DecodeCSRFile())}><Upload size={16}/>Open CSR file</button></div>
 <form onSubmit={e=>{e.preventDefault();void run(()=>backend().DecodeCSR(text))}}><label className="form-label">CSR PEM<textarea aria-label="CSR PEM" value={text} disabled={busy} onChange={e=>{setText(e.target.value);setResult(null)}} maxLength={4*1024*1024} spellCheck={false} placeholder={'-----BEGIN CERTIFICATE REQUEST-----\n…\n-----END CERTIFICATE REQUEST-----'}/></label><div className="decoder-actions"><span className="muted small">One CSR · up to 4 MiB · files are not saved</span><button className="primary" disabled={busy||!text.trim()}><FileSearch size={16}/>{busy?'Decoding…':'Decode CSR'}</button></div></form>
 {error&&<p className="banner error" role="alert">{error}</p>}
 {result&&<article className="decoded-request"><div className="request-intro"><div><p className="eyebrow">PKCS#10 · {result.format}</p><h2>{result.subject||'Empty subject'}</h2></div><span className={'badge '+(result.signatureStatus==='Valid'?'':'amber')}>Signature: {result.signatureStatus}</span></div><p className="muted small">{result.signatureDetail}</p><div className="summary-grid"><div><span>Public key</span><strong>{result.key}</strong></div><div><span>Signature algorithm</span><strong>{result.signatureAlgorithm}</strong></div></div>
 <section><h3>Subject · ordered RDNs</h3>{result.subjectFields.length?<Fields values={result.subjectFields}/>:<p className="muted">No subject attributes.</p>}</section>
 <section><div className="section-heading"><h3>Subject alternative names <span>{result.san.length}</span></h3>{result.san.length>8&&<input aria-label="Filter CSR SAN" placeholder="Filter names…" value={filter} onChange={e=>{setFilter(e.target.value);setLimit(100)}}/>}</div>{names.length?<><div className="sans">{names.slice(0,limit).map((s,i)=><div key={i}><span>{s.name}</span><code>{s.value}</code></div>)}</div>{names.length>limit&&<button onClick={()=>setLimit(limit+100)}>Show 100 more</button>}</>:<p className="muted">{filter?'No matching names.':'No subject alternative names requested.'}</p>}</section>
 <section><h3>Requested key usage</h3>{result.usage.length?<Fields values={result.usage}/>:<p className="muted">No KU or EKU requested.</p>}</section>
 <section><h3>Fingerprints & version</h3><Fields values={[{name:'CSR SHA-256',value:result.sha256},{name:'Public key · SPKI SHA-256',value:result.spki},{name:'Encoded PKCS#10 version',value:String(result.version)}]}/></section>
 <section><h3>Requested extensions <span>{result.extensions.length}</span></h3>{result.extensions.map(e=><details key={e.oid}><summary><code>{e.oid}</code>{e.critical&&<span className="badge amber">Critical</span>}<span className="muted">{e.hex.length/2} bytes</span></summary><pre>{e.hex}</pre></details>)}</section>
 <section><h3>CSR attributes <span>{result.attributes.length}</span></h3><p className="muted small">Original attribute encodings, including extensionRequest and unrecognised OIDs.</p>{result.attributes.map((a,i)=><details key={i}><summary><code>{a.oid}</code></summary><pre>{a.hex}</pre></details>)}</section>
 <details><summary>View CSR PEM</summary><pre>{result.pem}</pre></details>
 </article>}
 </div>
}
