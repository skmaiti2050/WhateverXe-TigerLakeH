#!/usr/bin/env python3
"""Execute the passive lifecycle installer and original callback ABI wrappers."""
from pathlib import Path
import subprocess, tempfile
ROOT=Path(__file__).resolve().parents[1]
source=(ROOT/'WhateverXe/kern_xe.cpp').read_text()
def extract(marker):
    a=source.index(marker); b=source.index('{',a+len(marker)); depth=0
    for i in range(b,len(source)):
        if source[i]=='{': depth+=1
        elif source[i]=='}':
            depth-=1
            if depth==0:return source[a:i+1]
    raise AssertionError(marker)
functions='\n'.join(extract(x) for x in (
    'static void tglS0Mark(void *owner,unsigned stage)',
    'static void tglS0TraceAccelSleep(void *owner)',
    'static void tglS0TraceAccelWake(void *owner)',
    'static IOReturn tglS0TracePower(void *owner,unsigned long state,IOService *service)',
    'static void tglS0InstallEvidence(KernelPatcher &patcher,size_t index,mach_vm_address_t address,size_t size)'))
process=extract('void XE::wrapTGLCSBProcess(void *streamer,uint32_t flags)')
assert process.index('tglS0Dispatch[io.engine].begin(key,witness)') < process.index('tglCSBMethods[handler](streamer,&entry)') < process.index('tglS0Dispatch[io.engine].complete(key,witness')
assert 'reinterpret_cast<uintptr_t>(&entry)' in process
# The witness text must be in a separate noinline frame AND called on the
# original fatal path after the one-shot claim; concatenating the bodies alone
# would not prove the helper is actually used.
witness=extract('static __attribute__((noinline)) void tglHostCSBFatalWitness(const uint32_t *entry,uint64_t &streamer)')
fatal=extract('static void tglHostCSBFatal(const char *reason,const uint32_t *entry,void *failedStreamer)')
assert 'noinline' in witness
assert 'slot.find(reinterpret_cast<uintptr_t>(entry),reinterpret_cast<uintptr_t>(current_thread()),receipt)' in witness
assert 'tglHostCSBFatalWitness(entry,streamer);' in fatal
assert fatal.index('tglFatalLogStorage.claim()') < fatal.index('tglHostCSBFatalWitness(entry,streamer);')
assert fatal.index('tglHostCSBFatalWitness(entry,streamer);') < fatal.index('auto &witnessText=tglFatalLogStorage.bytes.csb.witness;')
assert fatal.index('live={%s}') < fatal.index('trail(early)=%s')

# The eDP diagnostic route must remain under its original opt-in gate and the
# extracted helper must preserve symbol qualification, routing, and properties.
route=extract('void XE::installTGLEDPRefDiagRoute(KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size)')
process_kext=extract('bool XE::processKextFull(KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size)')
route_call='installTGLEDPRefDiagRoute(patcher,index,address,size);'
assert process_kext.count(route_call)==1
route_pos=process_kext.index(route_call)
gate_pos=process_kext.rfind('if (tglActive && xeProfile.family==XELP::Family::TigerLake',0,route_pos)
assert gate_pos>=0
gate=process_kext[gate_pos:route_pos]
assert '!display13FramebufferRequested' in gate
assert 'checkKernelArgument("-wex-tgl-edp-refdiag")' in gate
for token in ('solveSymbol<mach_vm_address_t>', 'memcmp(reinterpret_cast<void *>(fn),entry,sizeof(entry))',
              'patcher.routeMultiple(index,&route,1,address,size)',
              'TGLDisplayWakePWMRouteReady', 'TGLEDPDiagWakeRouteReady'):
    assert token in route
code=r'''
#include <cassert>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <iostream>
#include "kern_tgl_s0_evidence.hpp"
using mach_vm_address_t=uintptr_t;
using IOReturn=int;
struct IOService{};
struct OSSerializer { static OSSerializer *forTarget(void *,bool (*)(void *,void *,OSSerializer *)){return nullptr;} void release(){} };
static bool tglS0TimelineSerialize(void *,void *,OSSerializer *){return true;}
struct IORegistryEntry {
 static IORegistryEntry *getRegistryRoot(){static IORegistryEntry r;return &r;}
 void setProperty(const char *k,uint32_t v,int){assert(std::string(k)=="TGLS0EvidenceRoutes");mask=v;}
 void setProperty(const char *,OSSerializer *){}
 uint32_t mask=0;
};
static TGLS0Evidence::Timeline tglS0Timeline;
static bool tglS0EvidenceEnabled=false;
static uint32_t tglS0EvidenceRoutes=0;
static mach_vm_address_t tglS0OrgAccelSleep=0,tglS0OrgAccelWake=0,tglS0OrgPower=0;
static int owner,other;
static struct{void *owner;}tglHost{&owner};
static int sleepCalls=0,wakeCalls=0,powerCalls=0;
static IOService service;
static void nativeSleep(void *p){++sleepCalls;if(p==&owner)assert(tglS0Timeline.at(TGLS0Evidence::SleepEnter));}
static void nativeWake(void *p){++wakeCalls;if(p==&owner)assert(tglS0Timeline.at(TGLS0Evidence::WakeEnter));}
static IOReturn nativePower(void *p,unsigned long state,IOService *s){++powerCalls;assert(s==&service);if(p==&owner&&state==2)assert(tglS0Timeline.at(TGLS0Evidence::Power2Enter));return 0x1234;}
struct KernelPatcher {
 struct RouteRequest { const char *symbol;uintptr_t replacement;mach_vm_address_t *org;
  template<class T>RouteRequest(const char *s,T f,mach_vm_address_t &o):symbol(s),replacement(reinterpret_cast<uintptr_t>(f)),org(&o){}
 };
 const char *names[3]={"__ZN16IntelAccelerator15systemWillSleepEv","__ZN16IntelAccelerator13systemDidWakeEv","__ZN16IntelAccelerator13setPowerStateEmP9IOService"};
 uint32_t offsets[3]={0x28916,0x2897A,0x2A9B6};
 int fail=-1,wrong=-1;unsigned attempted=0;
 int id(const char *s){for(int i=0;i<3;++i)if(std::string(s)==names[i])return i;assert(false);return -1;}
 template<class T>T solveSymbol(size_t,const char *s,mach_vm_address_t base,size_t){int i=id(s);return base+offsets[i]+(i==wrong?1:0);}
 bool routeMultiple(size_t,RouteRequest *r,size_t n,mach_vm_address_t,size_t){assert(n==1);int i=id(r->symbol);attempted|=1U<<i;if(i==fail)return false;
  const uintptr_t originals[]={reinterpret_cast<uintptr_t>(nativeSleep),reinterpret_cast<uintptr_t>(nativeWake),reinterpret_cast<uintptr_t>(nativePower)};
  *r->org=originals[i];return true;}
 void clearError(){}
};
@FUNCTIONS@
int main(){
 const uint8_t h[]={0x55,0x48,0x89,0xE5,0x53,0x50,0x48,0x89,0xFB};
 const uint8_t p[]={0x55,0x48,0x89,0xE5,0x41,0x57,0x41,0x56,0x53,0x50,0x49,0x89,0xF6,0x48,0x89,0xFB};
 for(int scenario=0;scenario<4;++scenario){
  tglS0EvidenceEnabled=false;tglS0EvidenceRoutes=0;tglS0Timeline={};
  tglS0OrgAccelSleep=tglS0OrgAccelWake=tglS0OrgPower=0;
  KernelPatcher patcher;std::vector<uint8_t> image(0x2B000,0);
  memcpy(image.data()+0x28916,h,sizeof(h));memcpy(image.data()+0x2897A,h,sizeof(h));memcpy(image.data()+0x2A9B6,p,sizeof(p));
  if(scenario==1)patcher.fail=1;
  if(scenario==2)image[0x28916]=0xcc;
  if(scenario==3)patcher.wrong=2;
  tglS0InstallEvidence(patcher,0,reinterpret_cast<uintptr_t>(image.data()),image.size());
  const unsigned expected[]={7,5,6,3};assert(tglS0EvidenceRoutes==expected[scenario]);assert(IORegistryEntry::getRegistryRoot()->mask==expected[scenario]);assert(tglS0EvidenceEnabled);
  if(expected[scenario]&1){tglS0TraceAccelSleep(&owner);assert(tglS0Timeline.at(TGLS0Evidence::SleepExit)>tglS0Timeline.at(TGLS0Evidence::SleepEnter));auto old=tglS0Timeline.at(TGLS0Evidence::SleepExit);tglS0TraceAccelSleep(&other);assert(tglS0Timeline.at(TGLS0Evidence::SleepExit)==old);}
  if(expected[scenario]&2){tglS0TraceAccelWake(&owner);assert(tglS0Timeline.at(TGLS0Evidence::WakeExit)>tglS0Timeline.at(TGLS0Evidence::WakeEnter));}
  if(expected[scenario]&4){assert(tglS0TracePower(&owner,2,&service)==0x1234);assert(tglS0Timeline.at(TGLS0Evidence::Power2Exit)>tglS0Timeline.at(TGLS0Evidence::Power2Enter));auto old=tglS0Timeline.at(TGLS0Evidence::Power2Exit);assert(tglS0TracePower(&other,2,&service)==0x1234);assert(tglS0Timeline.at(TGLS0Evidence::Power2Exit)==old);assert(tglS0TracePower(&owner,1,&service)==0x1234);assert(tglS0Timeline.at(TGLS0Evidence::Power0Enter)==0);}
 }
 assert(sleepCalls==6&&wakeCalls==3&&powerCalls==9);
 std::cout<<"PASS native callback ABI, exact donor guard, partial routing, owner gate and unchanged return values\n";
}
'''.replace('@FUNCTIONS@',functions)
with tempfile.TemporaryDirectory(prefix='wex-s0-evidence-route-') as d:
    p=Path(d);(p/'test.cpp').write_text(code)
    subprocess.run(['clang++','-std=c++17','-O1','-g','-fsanitize=address,undefined','-I'+str(ROOT/'WhateverXe'),str(p/'test.cpp'),'-o',str(p/'test')],check=True)
    subprocess.run([str(p/'test')],check=True)

# Exercise the actual fatal witness formatter with the same read-only evidence
# and one-shot owned output. The expected wire text is built independently
# with explicit field names, not from production format strings.
witness_code=r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <iostream>
#include "kern_tgl_s0_evidence.hpp"
using namespace TGLS0Evidence;
static Dispatch tglS0Dispatch[6];
static Timeline tglS0Timeline;
static uint32_t tglS0EvidenceRoutes=7,tglS0Epoch=19,tglS0WakeCount=20;
static struct{uint32_t epoch;} tglS0Sleep[6];
static uint64_t tglS0LoadEvidence[6][4];
static uint32_t tglS0CaptureEvidence[6][6],tglS0WakeTrace[6][13],tglS0ResetEvidence[6][3];
static struct{struct{struct{char witness[1200];}csb;}bytes;}tglFatalLogStorage;
static uintptr_t current_thread(){return 123;}
@PRODUCTION@
@BOUNDED@
static std::string dec(uint64_t v){return std::to_string(v);}
static std::string hex(uint64_t v){std::ostringstream os;os<<std::hex<<v;return os.str();}
static std::string expected(const Receipt &r,bool found,bool validReceipt){
 auto v=r.q;const unsigned e=found?2:6;
 auto d=[&](Field f){return dec(v[f]);};auto h=[&](Field f){return hex(v[f]);};
 auto cap=[&](unsigned i){return e<6?(i==0&&!validReceipt?0U:tglS0CaptureEvidence[e][i]):0U;};
 auto wake=[&](unsigned i){return e<6?tglS0WakeTrace[e][i]:0U;};
 auto reset=[&](unsigned i){return e<6?tglS0ResetEvidence[e][i]:0U;};
 auto load=[&](unsigned i){return e<6?(i==0&&!validReceipt?0ULL:tglS0LoadEvidence[e][i]):0ULL;};
 auto stage=[&](unsigned i){return dec(tglS0Timeline.at(i));};
 return "exact="+dec(found)+" seq="+d(Ordinal)+" e="+dec(e)+" raw="+h(Raw)+
 " index/head/tail="+d(Index)+"/"+d(Head)+"/"+d(Tail)+" source/retry="+d(Source)+"/"+d(Retries)+
 " active="+d(Active)+" slots="+h(Slot0)+","+h(Slot1)+","+h(Slot2)+","+h(Slot3)+
 " prev="+d(PreviousOrdinal)+":"+h(PreviousRaw)+":"+d(PreviousIndex)+":"+d(PreviousActive)+":"+h(PreviousSlot0)+","+h(PreviousSlot1)+","+h(PreviousSlot2)+","+h(PreviousSlot3)+
 " mode="+h(InitMode)+" snap="+d(SnapshotEpoch)+"/"+dec(e<6?tglS0Sleep[e].epoch:0)+" wakeAction="+dec(e<6?wake(9):UINT32_MAX)+
 " cap="+dec(cap(0))+":"+hex(cap(1))+"/"+dec(cap(2))+"/"+dec(cap(3))+"/"+dec(cap(4))+"/"+dec(cap(5))+
 " wake="+dec(wake(0))+":"+hex(wake(6))+"/"+dec(wake(7))+"/"+hex(wake(8))+"/"+hex(wake(10))+"/"+dec(wake(11))+
 " resetRead="+hex(reset(0))+"/"+dec(reset(1))+"/"+dec(reset(2))+
 " load="+dec(load(0))+":"+dec(load(1))+":"+hex(load(2))+","+hex(load(3))+
 " routes="+hex(tglS0EvidenceRoutes)+" epoch="+dec(tglS0Epoch)+" wakeCount="+dec(tglS0WakeCount)+
 " life="+stage(SleepEnter)+"/"+stage(SleepExit)+","+stage(WakeEnter)+"/"+stage(WakeExit)+
 ",p0="+stage(Power0Enter)+"/"+stage(Power0Exit)+",p2="+stage(Power2Enter)+"/"+stage(Power2Exit)+
 ",bridge="+stage(BridgeSleepEnter)+"/"+stage(BridgeSleepExit)+",capture="+stage(CaptureEnter)+"/"+stage(CaptureExit)+
 ",off="+stage(IRQDisableEnter)+"/"+stage(IRQDisableExit)+",on="+stage(IRQEnableEnter)+"/"+stage(IRQEnableExit)+
 ",reset="+(e<6?stage(ResetEnter0+e):"0")+"/"+(e<6?stage(ResetExit0+e):"0");
}
template<size_t N>void checkCapacity(const uint32_t *entry,const std::string &text,uint64_t wanted){
 struct{char data[N];uint64_t guard;}out;memset(&out,0xcc,sizeof(out));out.guard=0x123456789abcdef0ULL;
 uint64_t streamer=999;boundedWitness(entry,streamer,out.data);
 assert(streamer==wanted);assert(out.guard==0x123456789abcdef0ULL);
 assert(std::string(out.data)==text.substr(0,N-1));
}
int main(){
 uint32_t words[2]{},foreign[2]{};auto key=reinterpret_cast<uintptr_t>(words);
 for(unsigned scenario=0;scenario<5;++scenario){
  for(auto &slot:tglS0Dispatch)slot={};
  Receipt receipt{};
  for(unsigned i=0;i<FieldCount;++i)receipt.q[i]=scenario==4?UINT64_MAX-i:100+i;
  receipt.q[Thread]=scenario==2?321:123;receipt.q[Engine]=2;
  for(unsigned i=0;i<8;++i)tglS0Dispatch[2].previous[i]=receipt.q[PreviousOrdinal+i];
  for(unsigned i=0;i<4;++i)tglS0LoadEvidence[2][i]=scenario==4?UINT64_MAX-i:300+i;
  for(unsigned i=0;i<6;++i)tglS0CaptureEvidence[2][i]=scenario==4?UINT32_MAX-i:400+i;
  for(unsigned i=0;i<13;++i)tglS0WakeTrace[2][i]=scenario==4?UINT32_MAX-i:500+i;
  for(unsigned i=0;i<3;++i)tglS0ResetEvidence[2][i]=scenario==4?UINT32_MAX-i:600+i;
  tglS0Sleep[2].epoch=42;
  for(unsigned i=0;i<StageCount;++i)tglS0Timeline.stages[i]=scenario==4?UINT64_MAX-i:700+i;
  if(scenario==3)tglS0LoadEvidence[2][0]=tglS0CaptureEvidence[2][0]=0;
  assert(tglS0Dispatch[2].begin(key,receipt));
  const auto *entry=scenario==1?foreign:words;bool found=scenario!=1&&scenario!=2;
  if(!found)receipt={};
  auto wanted=found?receipt.q[Streamer]:999ULL;
  const auto text=expected(receipt,found,scenario!=3);
  uint64_t streamer=999;memset(tglFatalLogStorage.bytes.csb.witness,0xcc,1200);
  tglHostCSBFatalWitness(entry,streamer);
  assert(streamer==wanted);assert(std::string(tglFatalLogStorage.bytes.csb.witness)==text.substr(0,1199));
  checkCapacity<1>(entry,text,wanted);checkCapacity<32>(entry,text,wanted);
  checkCapacity<256>(entry,text,wanted);checkCapacity<500>(entry,text,wanted);
  checkCapacity<800>(entry,text,wanted);checkCapacity<1200>(entry,text,wanted);
 }
 std::cout<<"PASS production fatal witness text, missing/mismatched receipts, invalid publication, maximum values and bounded prefixes\n";
}
'''
# Substitute only output storage binding for small-buffer boundary tests.
binding=' auto &witnessText=tglFatalLogStorage.bytes.csb.witness;'
assert witness.count(binding)==1
bounded=witness.replace('static __attribute__((noinline)) void tglHostCSBFatalWitness(const uint32_t *entry,uint64_t &streamer)', 'template<size_t N>static void boundedWitness(const uint32_t *entry,uint64_t &streamer,char (&witnessText)[N])').replace(binding,'')
with tempfile.TemporaryDirectory(prefix='wex-s0-evidence-witness-') as d:
    p=Path(d);(p/'test.cpp').write_text(witness_code.replace('@PRODUCTION@',witness).replace('@BOUNDED@',bounded))
    subprocess.run(['clang++','-std=c++17','-O1','-g','-fsanitize=address,undefined','-I'+str(ROOT/'WhateverXe'),str(p/'test.cpp'),'-o',str(p/'test')],check=True)
    subprocess.run([str(p/'test')],check=True)
