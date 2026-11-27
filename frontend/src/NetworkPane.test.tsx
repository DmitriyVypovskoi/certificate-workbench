import {beforeEach,expect,test,vi} from 'vitest';
import {render,screen,waitFor} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import NetworkPane from './NetworkPane';
import type {Backend,State,Certificate,NetworkPreview,NetworkResult} from './api';
const c={id:'a',commonName:'service.test',subject:'CN=service.test',issuer:'CN=issuer',pem:'PEM'} as Certificate;
const state:State={workspace:'/tmp/workbench',sources:[{id:'s',name:'bundle.pem',format:'PEM',saved:true,certificates:[c,{...c,id:'b',commonName:'issuer'}]}],warnings:[]};
const preview:NetworkPreview={issuerOptions:[{source:'s',index:1}],error:'',endpoints:[0,1].map(index=>({index,url:`http://ocsp${index}.test/status`,error:'',plan:{id:String(index),url:`http://ocsp${index}.test/status`,host:`ocsp${index}.test`,port:'80',address:'DNS after approval',method:'POST',purpose:'ocsp',data:'CertID only',bodyBytes:80,bodyHash:'abc'}}))};
const result:NetworkResult={kind:'ocsp',certificateID:'a',issuerID:'b',checkedAt:'2026-09-08T00:00:00Z',state,warnings:[],items:[{url:'http://ocsp0.test/status',finalURL:'',status:'good',detail:'Authenticated response',fromCache:true,route:'',fetchedAt:'2026-09-08T00:00:00Z',added:0,evidence:{status:'good',detail:'',thisUpdate:'2026-09-08T00:00:00Z',nextUpdate:'2026-09-09T00:00:00Z',expiresAt:'2026-09-09T00:00:00Z',producedAt:'',revokedAt:'',reason:0}}]};
let api:Backend;
beforeEach(()=>{api={PreviewNetwork:vi.fn().mockResolvedValue(preview),NetworkPreferences:vi.fn().mockResolvedValue({ask:true,running:false}),RunNetwork:vi.fn().mockResolvedValue(result),SetNetworkConfirmations:vi.fn().mockResolvedValue({ask:true,running:false}),CancelNetwork:vi.fn().mockResolvedValue(undefined)} as unknown as Backend;window.go={main:{App:api}}});
test('preview is local, selected destinations are explicit, and cache is labelled',async()=>{const user=userEvent.setup();const onState=vi.fn();render(<NetworkPane state={state} hidden={false} onState={onState} initialRef={{source:'s',index:0}}/>);await waitFor(()=>expect((screen.getByLabelText('Issuer certificate') as HTMLSelectElement).value).toBe('s:1'));await waitFor(()=>expect(screen.getByRole('button',{name:'Check selected endpoints'}).hasAttribute('disabled')).toBe(false));expect(api.RunNetwork).not.toHaveBeenCalled();await user.click(screen.getByLabelText('Use destination 2'));await user.click(screen.getByRole('button',{name:'Check selected endpoints'}));await screen.findByText('Local cache · revalidated');expect(api.RunNetwork).toHaveBeenCalledWith({certificate:{source:'s',index:0},issuer:{source:'s',index:1},kind:'ocsp',method:'POST',selected:[0],refresh:false});expect(onState).toHaveBeenCalledWith(state);await user.selectOptions(screen.getByLabelText('OCSP method'),'GET');expect(screen.queryByText('Not revoked · verified evidence')).toBeNull()});
test('disabling confirmations obeys the native dialog result',async()=>{const user=userEvent.setup();render(<NetworkPane state={state} hidden={false} onState={vi.fn()} initialRef={{source:'s',index:0}}/>);await user.click(screen.getByLabelText('Ask before network requests'));await waitFor(()=>expect(api.SetNetworkConfirmations).toHaveBeenCalledWith(false));expect((screen.getByLabelText('Ask before network requests') as HTMLInputElement).checked).toBe(true);expect(api.RunNetwork).not.toHaveBeenCalled()});
test('cancel is exposed while running and unknown is never shown as good',async()=>{let resolve!:(r:NetworkResult)=>void;api.RunNetwork=vi.fn(()=>new Promise<NetworkResult>(r=>{resolve=r}));const user=userEvent.setup();render(<NetworkPane state={state} hidden={false} onState={vi.fn()} initialRef={{source:'s',index:0}}/>);await waitFor(()=>expect(screen.getByRole('button',{name:'Check selected endpoints'}).hasAttribute('disabled')).toBe(false));await user.click(screen.getByRole('button',{name:'Check selected endpoints'}));await user.click(screen.getByRole('button',{name:'Cancel request'}));expect(api.CancelNetwork).toHaveBeenCalledOnce();resolve({...result,items:[{...result.items[0],status:'not-checked',detail:'Request cancelled',fromCache:false,fetchedAt:''}]});await screen.findByText('Request cancelled');expect(screen.queryByText('Not revoked · verified evidence')).toBeNull()});

test('expired displayed evidence cannot keep a green verdict',async()=>{api.RunNetwork=vi.fn().mockResolvedValue({...result,items:[{...result.items[0],evidence:{...result.items[0].evidence,expiresAt:'2000-01-01T00:00:00Z'}}]});const user=userEvent.setup();render(<NetworkPane state={state} hidden={false} onState={vi.fn()} initialRef={{source:'s',index:0}}/>);await waitFor(()=>expect(screen.getByRole('button',{name:'Check selected endpoints'}).hasAttribute('disabled')).toBe(false));await user.click(screen.getByRole('button',{name:'Check selected endpoints'}));await screen.findByText('Evidence expired since this check. Run the check again.');expect(screen.queryByText('Not revoked · verified evidence')).toBeNull()});

test('CRL components cannot look good without a complete combined verdict',async()=>{
 api.RunNetwork=vi.fn().mockResolvedValue({...result,kind:'crl',crl:{...result.items[0].evidence,status:'unknown',detail:'Only partial revocation reason coverage'},items:[{...result.items[0],status:'component',detail:'Complete CRL · signature authenticated'}]});
 const user=userEvent.setup();render(<NetworkPane state={state} hidden={false} onState={vi.fn()} initialRef={{source:'s',index:0}}/>);
 await user.selectOptions(screen.getByLabelText('Operation'),'crl');await waitFor(()=>expect(screen.getByRole('button',{name:'Check selected endpoints'}).hasAttribute('disabled')).toBe(false));await user.click(screen.getByRole('button',{name:'Check selected endpoints'}));
 await screen.findByText('Unknown · incomplete evidence');expect(screen.getByText('Authenticated CRL component')).toBeTruthy();expect(screen.queryByText('Not revoked · verified evidence')).toBeNull();expect(screen.queryByText('Not revoked · all reasons covered')).toBeNull();
});
test('combined CRL verdict expires and changes of input clear it',async()=>{
 api.RunNetwork=vi.fn().mockResolvedValue({...result,kind:'crl',crl:{...result.items[0].evidence,status:'good',expiresAt:'2000-01-01T00:00:00Z'},items:[]});
 const user=userEvent.setup();render(<NetworkPane state={state} hidden={false} onState={vi.fn()} initialRef={{source:'s',index:0}}/>);
 await user.selectOptions(screen.getByLabelText('Operation'),'crl');await waitFor(()=>expect(screen.getByRole('button',{name:'Check selected endpoints'}).hasAttribute('disabled')).toBe(false));await user.click(screen.getByRole('button',{name:'Check selected endpoints'}));
 await screen.findByText('Evidence expired since this check. Run the check again.');expect(screen.queryByText('Not revoked · all reasons covered')).toBeNull();
 await user.selectOptions(screen.getByLabelText('Operation'),'ocsp');expect(screen.queryByRole('article',{name:'Combined CRL result'})).toBeNull();
});

test.each(['certificate', 'issuer'])('replacing the %s in a saved file clears evidence and refreshes the preview', async (changed) => {
 const index = changed === 'certificate' ? 0 : 1;
 const item = result.items[0];
 api.RunNetwork = vi.fn().mockResolvedValue({
  ...result,
  items: [{...item, evidence: {...item.evidence, expiresAt: '2099-01-01T00:00:00Z'}}],
 });
 const user = userEvent.setup();
 const props = {hidden: false, onState: vi.fn(), initialRef: {source: 's', index: 0}};
 const {rerender} = render(<NetworkPane state={state} {...props}/>);
 const check = screen.getByRole('button', {name: 'Check selected endpoints'});
 await waitFor(() => expect(check.hasAttribute('disabled')).toBe(false));
 await user.click(check);
 await screen.findByText('Not revoked · verified evidence');
 const previewCalls = vi.mocked(api.PreviewNetwork).mock.calls.length;

 const source = state.sources[0];
 const certificates = source.certificates.map((cert, i) => i === index
  ? {...cert, id: 'replacement', commonName: 'replacement.test'}
  : cert);
 rerender(<NetworkPane state={{...state, sources: [{...source, certificates}]}} {...props}/>);
 expect(screen.queryByText('Not revoked · verified evidence')).toBeNull();
 await waitFor(() => expect(api.PreviewNetwork).toHaveBeenCalledTimes(previewCalls + 1));
});

test('expired OCSP evidence does not trigger the current revocation alert', async () => {
 const item = result.items[0];
 api.RunNetwork = vi.fn().mockResolvedValue({
  ...result,
  items: [{...item, status: 'revoked', evidence: {
   ...item.evidence, status: 'revoked', expiresAt: '2000-01-01T00:00:00Z',
  }}],
 });
 const user = userEvent.setup();
 render(<NetworkPane state={state} hidden={false} onState={vi.fn()} initialRef={{source: 's', index: 0}}/>);
 const check = screen.getByRole('button', {name: 'Check selected endpoints'});
 await waitFor(() => expect(check.hasAttribute('disabled')).toBe(false));
 await user.click(check);
 await screen.findByText('Evidence expired since this check. Run the check again.');
 expect(screen.queryByText('At least one authenticated response reports this certificate as revoked.')).toBeNull();
});
