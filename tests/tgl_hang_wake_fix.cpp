#include "kern_tgl_hang_wake_fix.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>
#include <utility>

static void testInvariants() {
	using namespace TGLHangWakeFix;
	assert(verifyJumpTableInvariants());
	const uint32_t expectedOld[JumpTableEntries] {
		0x2DC09U, // [0] RCS0
		0x2E3D1U, // [1] CCS0 (unbalanced SafeForceWake(false, 4))
		0x2DDF8U, // [2] BCS0
		0x2DFEAU, // [3] VCS0
		0x2E438U, // [4] VCS2 (clean epilogue)
		0x2E1DCU  // [5] VECS0
	};
	for (size_t i = 0; i < JumpTableEntries; ++i) {
		const uint32_t oldTarget = static_cast<uint32_t>(static_cast<int32_t>(JumpTableOffset) + readLE32S(Find + i * 4U));
		const uint32_t newTarget = static_cast<uint32_t>(static_cast<int32_t>(JumpTableOffset) + readLE32S(Replace + i * 4U));
		assert(oldTarget == expectedOld[i]);
		if (i == 1U) {
			assert(newTarget == EpilogueOffset);
			assert(newTarget == expectedOld[4]);
		} else {
			assert(newTarget == oldTarget);
		}
	}
	assert(Prologue[0] == 0x55 && Epilogue[14] == 0xC3);
}

static void testDonorByteMatcher() {
	using namespace TGLHangWakeFix;
	const size_t minSize = JumpTableOffset + JumpTableBytes;
	std::vector<uint8_t> img(minSize, 0xCC);
	memcpy(img.data() + GatherKeyRingDataOffset, Prologue, sizeof(Prologue));
	memcpy(img.data() + EpilogueOffset, Epilogue, sizeof(Epilogue));
	memcpy(img.data() + EntrySetupOffset, EntrySetup, sizeof(EntrySetup));
	memcpy(img.data() + DispatchOffset, Dispatch, sizeof(Dispatch));
	memcpy(img.data() + UnbalancedTailOffset, UnbalancedTail, sizeof(UnbalancedTail));
	memcpy(img.data() + JumpTableOffset, Find, JumpTableBytes);

	assert(matchesDonorBytes(img.data(), img.size()));
	assert(!matchesDonorBytes(nullptr, img.size()));
	assert(!matchesDonorBytes(img.data(), minSize - 1U));

	// Mutate every byte in each newly qualified body range independently.
	for (const auto &range : {std::pair<size_t,size_t>{EntrySetupOffset,sizeof(EntrySetup)},
	                         {DispatchOffset,sizeof(Dispatch)},{UnbalancedTailOffset,sizeof(UnbalancedTail)}}) {
		for (size_t i=0;i<range.second;++i) {
			auto bad=img; bad[range.first+i]^=1;
			assert(!matchesDonorBytes(bad.data(),bad.size()));
		}
	}
	// The external relocation is deliberately not part of the guard.
	for(size_t i=0x2dbde;i<0x2dbe2;++i) img[i]^=1;
	assert(matchesDonorBytes(img.data(),img.size()));

	// Mutated prologue must fail
	{
		auto bad = img;
		bad[GatherKeyRingDataOffset + 3] ^= 0x01;
		assert(!matchesDonorBytes(bad.data(), bad.size()));
	}
	// Mutated epilogue must fail
	{
		auto bad = img;
		bad[EpilogueOffset + 14] = 0x90;
		assert(!matchesDonorBytes(bad.data(), bad.size()));
	}
	// Mutated jump table must fail
	{
		auto bad = img;
		bad[JumpTableOffset + 4] ^= 0xFF;
		assert(!matchesDonorBytes(bad.data(), bad.size()));
	}
	// Already-patched image must not re-match Find
	{
		auto patched = img;
		memcpy(patched.data() + JumpTableOffset, Replace, JumpTableBytes);
		assert(!matchesDonorBytes(patched.data(), patched.size()));
	}
}

int main() {
	testInvariants();
	testDonorByteMatcher();
	std::printf("tgl_hang_wake_fix PASS\n");
	return 0;
}
