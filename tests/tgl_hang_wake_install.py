#!/usr/bin/env python3
"""Exercise the actual production installer on a pinned donor in host RAM.

Lilu symbol lookup / block write are modeled, never load a kext.
"""
from pathlib import Path
import hashlib, subprocess, sys, tempfile
root=Path(__file__).resolve().parents[1]
src=(root/'WhateverXe/kern_xe.cpp').read_text()
a=src.index('static bool installTGLHangWakeFix(')
b=src.index('\nstatic bool installTGLHeapDepthResolve',a)
install=src[a:b]
assert install.count('routeBlock(')==1
p=Path(sys.argv[1])
assert hashlib.sha256(p.read_bytes()).hexdigest()=='6c8ab6cce50b9529679ee4fdf5b1c37d091677d945076f41cb4b7f8196c51449'
harness=r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <vector>
#include <utility>
#include <cerrno>
#include "kern_tgl_hang_wake_fix.hpp"
using mach_vm_address_t=uintptr_t;
struct KernelPatcher {
 enum class Error { NoError, MemoryProtection };
 Error err=Error::NoError;
 mach_vm_address_t symbol=0,expected=0;
 unsigned calls=0;
 unsigned mode=0;
 template<class T> T solveSymbol(size_t,const char *name,mach_vm_address_t,size_t) {
  assert(!strcmp(name,"__ZN16IntelAccelerator17gatherKeyRingDataE10IGHwCsType"));
  return static_cast<T>(symbol);
 }
 void clearError() {err=Error::NoError;}
 Error getError() {return err;}
 mach_vm_address_t routeBlock(mach_vm_address_t at,const uint8_t *p,size_t n) {
  ++calls;assert(at==expected && n==1 && *p==0xf0);
  if(mode==1){err=Error::MemoryProtection;return EINVAL;}
  if(mode==2)return EINVAL;
  if(mode==3)return 0; // success claim without write
  memcpy(reinterpret_cast<void*>(at),p,n);return 0;
 }
};
"""+install+r"""
int main(int argc,char **argv) {
 assert(argc==2);
 std::ifstream f(argv[1],std::ios::binary);
 const std::vector<uint8_t> donor((std::istreambuf_iterator<char>(f)),{});
 using namespace TGLHangWakeFix;
 assert(matchesDonorBytes(donor.data(),donor.size()));
 unsigned cases=0;
 auto run=[&](std::vector<uint8_t> image,unsigned mode,bool wrongSymbol,size_t size,bool ok,unsigned expectedCalls) {
  const auto before=image;KernelPatcher k;
  auto base=reinterpret_cast<mach_vm_address_t>(image.data());
  k.symbol=base+GatherKeyRingDataOffset+wrongSymbol;
  k.expected=base+JumpTableOffset+ChangedByte;k.mode=mode;
  assert(installTGLHangWakeFix(k,0,base,size)==ok);
  assert(k.calls==expectedCalls && k.getError()==KernelPatcher::Error::NoError);
  size_t changed=0;
  for(size_t i=0;i<image.size();++i) if(image[i]!=before[i]) {
    ++changed;assert(i==JumpTableOffset+ChangedByte && image[i]==0xf0);
  }
  assert(changed==unsigned(ok));++cases;
 };
 run(donor,0,false,donor.size(),true,1);
 for(unsigned mode:{1U,2U,3U})run(donor,mode,false,donor.size(),false,1);
 run(donor,0,true,donor.size(),false,0);
 run(donor,0,false,JumpTableOffset+JumpTableBytes-1,false,0);
 auto patched=donor;patched[JumpTableOffset+ChangedByte]=0xf0;
 run(patched,0,false,patched.size(),false,0);
 for(const auto &range:{std::pair<size_t,size_t>{GatherKeyRingDataOffset,sizeof(Prologue)},
  {EntrySetupOffset,sizeof(EntrySetup)},{DispatchOffset,sizeof(Dispatch)},
  {UnbalancedTailOffset,sizeof(UnbalancedTail)},{EpilogueOffset,sizeof(Epilogue)},{JumpTableOffset,JumpTableBytes}}) {
  for(size_t i=0;i<range.second;++i) {
   auto bad=donor;bad[range.first+i]^=1;run(bad,0,false,bad.size(),false,0);
  }
 }
 auto relocated=donor;for(size_t i=0x2dbde;i<0x2dbe2;++i)relocated[i]^=1;
 run(relocated,0,false,relocated.size(),true,1);
 std::printf("PASS actual installer: %u scenarios, one-byte write, byte guards, symbol/size/write failure\n",cases);
}
"""
with tempfile.TemporaryDirectory() as d:
 d=Path(d);cpp=d/'install.cpp';cpp.write_text(harness)
 subprocess.run(['xcrun','clang++','-std=c++17','-Wall','-Wextra','-Werror','-O2','-I'+str(root/'WhateverXe'),str(cpp),'-o',str(d/'install')],check=True)
 subprocess.run([str(d/'install'),str(p)],check=True)
