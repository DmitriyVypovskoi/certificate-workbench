import {expect,test,vi} from 'vitest';
import {certificatePool,discoverChain} from './chainDiscovery';
import type {Backend,Certificate,ChainConfig,State,SystemTrustView} from './api';
const leaf={id:'leaf',subject:'Leaf',issuer:'Issuer',pem:'leaf PEM'} as Certificate;
const issuer={id:'issuer',subject:'Issuer',issuer:'Root',pem:'issuer PEM'} as Certificate;
const root={id:'root',subject:'Root',issuer:'Root',pem:'root PEM'} as Certificate;
const state:State={workspace:'/workspace',sources:[{id:'s',name:'leaf.pem',format:'PEM',saved:false,certificates:[leaf]}],warnings:[]};
const sys:SystemTrustView={status:'available',detail:'',revision:'r',anchors:['root'],excluded:[],unsupported:[],certificates:[{...root,origin:'System snapshot'}]};
const base:ChainConfig={version:1,certificates:[],path:['leaf'],anchors:[],excluded:[],useSystem:true,purpose:'tls-server',name:'',at:''};
function fixture(){
 const next={...state,sources:[...state.sources,{...state.sources[0],id:'aia',name:'aia.pem',certificates:[issuer]}]};
 const api={BuildChainCandidates:vi.fn().mockResolvedValueOnce([{path:['leaf'],complete:false}]).mockResolvedValue([{path:['leaf','issuer','root'],complete:true}]),PreviewNetwork:vi.fn().mockImplementation(input=>Promise.resolve({endpoints:input.chainCertificate==='leaf PEM'?[{index:0,url:'http://issuer.test',error:''}]:[],error:'',issuerOptions:[]})),RunNetwork:vi.fn().mockResolvedValue({state:next,items:[{url:'http://issuer.test',status:'issuer-found',detail:'Issuer signature checked',fromCache:false}],warnings:[]})} as unknown as Backend;
 return {api,next};
}
test('starts from the import, follows AIA, then joins the local root without adding trust',async()=>{
 const {api,next}=fixture(),publish=vi.fn();
 expect(certificatePool(state,[],sys)[0].id).toBe('leaf');
 await discoverChain(api,base,'leaf',state,[],sys,true,()=>false,publish,vi.fn());
 expect(api.BuildChainCandidates).toHaveBeenNthCalledWith(1,expect.objectContaining({certificates:['leaf PEM'],anchors:[]}), 'leaf');
 expect(api.RunNetwork).toHaveBeenCalledWith(expect.objectContaining({chainCertificate:'leaf PEM',kind:'aia',selected:[0]}));
 expect(publish).toHaveBeenLastCalledWith(next,expect.any(Array),[{path:['leaf','issuer','root'],complete:true}]);
 expect(api.PreviewNetwork).not.toHaveBeenCalledWith(expect.objectContaining({chainCertificate:'root PEM'}));
});
test('local-only mode performs no endpoint preview or request',async()=>{
 const {api}=fixture();await discoverChain(api,base,'leaf',state,[],sys,false,()=>false,vi.fn(),vi.fn());
 expect(api.RunNetwork).not.toHaveBeenCalled();expect(api.PreviewNetwork).not.toHaveBeenCalled();
});
test('declining AIA keeps the local path and stops further network prompts',async()=>{
 const {api}=fixture();api.RunNetwork=vi.fn().mockResolvedValue({state,items:[{url:'http://issuer.test',status:'not-checked',detail:'Declined'}],warnings:[]});api.BuildChainCandidates=vi.fn().mockResolvedValue([{path:['leaf'],complete:false}]);
 const publish=vi.fn(),log=vi.fn();await discoverChain(api,base,'leaf',state,[],sys,true,()=>false,publish,log);
 expect(api.RunNetwork).toHaveBeenCalledOnce();expect(publish).toHaveBeenLastCalledWith(state,expect.any(Array),[{path:['leaf'],complete:false}]);expect(log).toHaveBeenLastCalledWith(expect.stringContaining('declined'));
});
test('stale endpoint preview cannot send a request after selection changes',async()=>{
 const {api}=fixture();let stopped=false;api.PreviewNetwork=vi.fn().mockImplementation(()=>{stopped=true;return Promise.resolve({endpoints:[{index:0,error:''}]})});
 await discoverChain(api,base,'leaf',state,[],sys,true,()=>stopped,vi.fn(),vi.fn());expect(api.RunNetwork).not.toHaveBeenCalled();
});
test('a repeated issuer path cannot create an unbounded AIA loop',async()=>{
 const {api}=fixture();api.BuildChainCandidates=vi.fn().mockResolvedValue([{path:['leaf'],complete:false}]);
 await discoverChain(api,base,'leaf',state,[],sys,true,()=>false,vi.fn(),vi.fn());expect(api.RunNetwork).toHaveBeenCalledOnce();
});
