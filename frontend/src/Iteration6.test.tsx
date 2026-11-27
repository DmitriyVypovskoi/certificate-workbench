import {beforeEach,expect,test,vi} from 'vitest';
import {render,screen,waitFor} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import Compare,{comparisonRows} from './Compare';
import ChainsPane from './ChainsPane';
import KeysPane from './KeysPane';
import type {Backend,Certificate,State,PFXView,ChainCheck} from './api';
const cert:Certificate={id:'a'.repeat(64),commonName:'service.test',subject:'CN=service.test',issuer:'CN=root',serial:'01',version:3,notBefore:'2026-01-01',notAfter:'2027-01-01',key:'RSA 4096',signature:'SHA256-RSA',sha256:'AA',sha1:'BB',spki:'CC',subjectFields:[],issuerFields:[],san:[{name:'DNS',value:'a.test'},{name:'DNS',value:'b.test'}],constraints:[],endpoints:[],extensions:[],pem:'leaf PEM',validity:'Within validity period'};
const root={...cert,id:'b'.repeat(64),commonName:'root',subject:'CN=root',pem:'root PEM',serial:'02'};
const state:State={workspace:'/tmp/workbench',sources:[{id:'s',name:'bundle.pem',format:'PEM',saved:true,certificates:[cert,root]}],warnings:[]};
const verdict:ChainCheck={pathStatus:'pass',nameStatus:'not-performed',purposeStatus:'pass',revocationStatus:'not-performed',reason:'Validated exact path',depth:-1,selectionID:'selection',profileRevision:'revision',checkedAt:'2026-09-08T00:00:00Z',policy:'test policy',mode:'Custom trust profile'};
const pfx:PFXView={name:'two-identities.pfx',id:'pfx',unlocked:true,objects:[{id:0,kind:'key',name:'First identity',description:'RSA 4096',fingerprint:'pub0',localKeyID:''},{id:1,kind:'key',name:'Second identity',description:'ECC P384',fingerprint:'pub1',localKeyID:''}],pairs:[]};
let api:Backend;
beforeEach(()=>{api={LoadSystemTrust:vi.fn().mockResolvedValue({status:'unavailable',detail:'Test snapshot unavailable',revision:'',certificates:[],anchors:[],excluded:[],unsupported:[]}),ListChainConfigs:vi.fn().mockResolvedValue([]),ValidateChain:vi.fn().mockResolvedValue(verdict),NetworkPreferences:vi.fn().mockResolvedValue({ask:true,running:false}),PreviewNetwork:vi.fn().mockResolvedValue({endpoints:[],error:"",issuerOptions:[]}),BuildChainCandidates:vi.fn().mockResolvedValue([{path:[cert.id],complete:false}]),ListKeys:vi.fn().mockResolvedValue([]),PFXState:vi.fn().mockResolvedValue(pfx),ExtractPFXKeys:vi.fn().mockResolvedValue('saved')} as unknown as Backend;window.go={main:{App:api}}});
test('comparison ignores SAN ordering and exposes changed extensions',async()=>{
 const b={...cert,san:[...cert.san].reverse(),extensions:[{oid:'1.2.3',critical:true,hex:'1234'}]};const rows=comparisonRows(cert,b);
 expect(rows.find(r=>r.name==='SAN')?.different).toBe(false);expect(rows.find(r=>r.name==='Extension 1.2.3')?.different).toBe(true);
 const user=userEvent.setup();render(<Compare state={{...state,sources:[{...state.sources[0],certificates:[cert,b]}]}}/>);expect(screen.getByText('1 differing fields')).toBeTruthy();await user.click(screen.getByLabelText('Differences only'));expect(screen.getByText('SAN')).toBeTruthy();
});
test('manual movement and exclusion clear the previous verdict without automatic validation',async()=>{
 const user=userEvent.setup();render(<ChainsPane state={state} hidden={false}/>);await waitFor(()=>expect(screen.getByRole('button',{name:'Validate chain'}).hasAttribute('disabled')).toBe(false));await user.click(screen.getByText('Trust & validation settings'));await screen.findByText(/Test snapshot unavailable/);
 await user.click(screen.getByLabelText('Include system trust (default)'));await user.click(screen.getByText('Add a certificate manually'));
 await user.selectOptions(screen.getByLabelText('Certificate to add'),root.id);await user.click(screen.getByRole('button',{name:'Add'}));
 await user.click(screen.getByRole('button',{name:'Validate chain'}));await screen.findByText('Path: pass');expect(api.ValidateChain).toHaveBeenCalledWith(expect.objectContaining({path:[cert.id,root.id],useSystem:false}));
 await user.click(screen.getByRole('button',{name:'Move certificate 2 up'}));expect(screen.queryByText('Path: pass')).toBeNull();expect(api.ValidateChain).toHaveBeenCalledOnce();
 await user.click(screen.getByRole('button',{name:'Validate chain'}));await screen.findByText('Path: pass');await user.click(screen.getAllByLabelText('Exclude in this profile')[0]);expect(screen.queryByText('Path: pass')).toBeNull();expect(api.ValidateChain).toHaveBeenCalledTimes(2);
});
test('a late validation response cannot resurrect a verdict after an edit',async()=>{
 let resolve!:(v:ChainCheck)=>void;api.ValidateChain=vi.fn(()=>new Promise<ChainCheck>(r=>{resolve=r}));
 const user=userEvent.setup();render(<ChainsPane state={state} hidden={false}/>);await waitFor(()=>expect(screen.getByRole('button',{name:'Validate chain'}).hasAttribute('disabled')).toBe(false));await user.click(screen.getByText('Trust & validation settings'));await screen.findByText(/Test snapshot unavailable/);await user.click(screen.getByRole('button',{name:'Validate chain'}));await user.selectOptions(screen.getByLabelText('Purpose'),'tls-client');resolve(verdict);await waitFor(()=>expect(screen.getByRole('button',{name:'Validate chain'}).hasAttribute('disabled')).toBe(false));expect(screen.queryByText('Path: pass')).toBeNull();
});
test('PFX extraction sends only selected IDs and failed unlock removes old objects',async()=>{
 const user=userEvent.setup();render(<KeysPane state={state} hidden={false} onState={vi.fn()}/>);await user.click(screen.getByRole('button',{name:'Inspect / extract PFX'}));await screen.findByText('key #0 · First identity');await user.click(screen.getByLabelText('Extract key 1'));await user.click(screen.getByRole('button',{name:'Extract 1 selected key(s)'}));await waitFor(()=>expect(api.ExtractPFXKeys).toHaveBeenCalledWith([1],false,'','extracted'));
 api.UnlockPFX=vi.fn().mockRejectedValue(new Error('Invalid password'));api.PFXState=vi.fn().mockResolvedValue({...pfx,unlocked:false,objects:[],pairs:[]});await user.type(screen.getByLabelText('Container password'),'bad-pass');await user.click(screen.getByRole('button',{name:'Inspect container'}));await screen.findByRole('alert');expect(screen.queryByText('key #0 · First identity')).toBeNull();expect((screen.getByLabelText('Container password') as HTMLInputElement).value).toBe('');
});

test('TLS navigation carries its independent verification name into chain building',async()=>{
 render(<ChainsPane state={state} hidden={false} initialID={cert.id} initialName="original-host.test" requestToken={1}/>);
 await waitFor(()=>expect(api.BuildChainCandidates).toHaveBeenCalledWith(expect.objectContaining({path:[cert.id],purpose:'tls-server',name:'original-host.test'}),cert.id));
 expect(api.ValidateChain).not.toHaveBeenCalled();
});
