#pragma once

#include <Platform.hpp>

#if defined(TULIP_HOOK_POSIX)

#include "Target.hpp"

#include <vector>

namespace tulip::hook {

	class PosixTarget : public Target {
	public:
		using Target::Target;

		Result<> allocatePage() override;
		Result<uint32_t> getProtection(void* address) override;
		Result<> protectMemory(void* address, size_t size, uint32_t protection) override;
		Result<> rawWriteMemory(void* destination, void const* source, size_t size) override;
		uint32_t getWritableProtection() override;

		Result<void*> allocateNearArea(size_t size, void* nearAddress) override;

		virtual int64_t getNearAllocationRange();

	private:
		struct NearPage {
			uintptr_t m_address;
			size_t m_size;
			size_t m_offset;
		};
		std::vector<NearPage> m_nearPages;

		void* mapNearPage(uintptr_t low, uintptr_t high, uintptr_t target);
	};

}

#endif
