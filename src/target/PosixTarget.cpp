#include "PosixTarget.hpp"

#include <Platform.hpp>
#include <cstring>
#include <stdexcept>

using namespace tulip::hook;

#if defined(TULIP_HOOK_POSIX)

#include <algorithm>
#include <cstdio>
#include <limits>
#include <sstream>
#include <sys/mman.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

Result<> PosixTarget::allocatePage() {
	auto const protection = PROT_READ | PROT_WRITE | PROT_EXEC;
	auto const flags = MAP_PRIVATE | MAP_ANONYMOUS;

	auto ret = mmap(nullptr, 0x10000, protection, flags, -1, 0);
	if (ret == MAP_FAILED) {
		return Err(Error{Error::AllocatePageFail, strerror(errno)});
	}

	m_allocatedPage = reinterpret_cast<void*>(ret);
	m_currentOffset = 0;
	m_remainingOffset = 0x10000;

	return Ok();
}

Result<uint32_t> PosixTarget::getProtection(void* address) {
	// why
	// just why does posix not have get protection
	return Ok(this->getWritableProtection());
}

Result<> PosixTarget::protectMemory(void* address, size_t size, uint32_t protection) {
	auto const pageSize = getpagesize();
	auto const pageMask = pageSize - 1;

	auto const ptr = reinterpret_cast<uintptr_t>(address);
	auto const alignedPtr = ptr & (~pageMask);
	auto const beginSize = ptr - alignedPtr;
	auto const pageCount = (beginSize + size + pageMask) / pageSize;
	auto const alignedSize = pageCount * pageSize;

	auto status = mprotect(reinterpret_cast<void*>(alignedPtr), alignedSize, protection);

	if (status != 0) {
		return Err(Error{Error::ProtectMemoryFail, strerror(errno)});
	}
	return Ok();
}

Result<> PosixTarget::rawWriteMemory(void* destination, void const* source, size_t size) {
	std::memcpy(destination, source, size);
	return Ok();
}

uint32_t PosixTarget::getWritableProtection() {
	return PROT_READ | PROT_WRITE | PROT_EXEC;
}

int64_t PosixTarget::getNearAllocationRange() {
	return 0;
}

namespace {
	constexpr uintptr_t nearPageSize = 0x10000;
	constexpr size_t nearAlignment = 0x10;
	// i couldn't find a way to do it without limited attempts :(
	constexpr size_t maxNearAttempts = 64;

	uintptr_t alignDown(uintptr_t value, uintptr_t alignment) {
		return value & ~(alignment - 1);
	}

	uintptr_t alignUp(uintptr_t value, uintptr_t alignment) {
		return alignDown(value + alignment - 1, alignment);
	}

	struct MappedRange {
		uintptr_t m_start;
		uintptr_t m_end;
	};

	std::vector<MappedRange> readMappedRanges() {
		std::vector<MappedRange> ranges;
		auto file = std::fopen("/proc/self/maps", "r");
		if (!file) return ranges;

		char line[512];
		// why do std string tools have the most confusing syntax ever
		while (std::fgets(line, sizeof(line), file)) {
			unsigned long long start = 0, end = 0;
			if (std::sscanf(line, "%llx-%llx", &start, &end) == 2)
				ranges.push_back({static_cast<uintptr_t>(start), static_cast<uintptr_t>(end)});

			while (!std::strchr(line, '\n') && std::fgets(line, sizeof(line), file)) {}
		}
		std::fclose(file);

		std::sort(ranges.begin(), ranges.end(), [](auto const& a, auto const& b) {
			return a.m_start < b.m_start;
		});
		return ranges;
	}

	uintptr_t distance(uintptr_t a, uintptr_t b) {
		return a > b ? a - b : b - a;
	}
}

void* PosixTarget::mapNearPage(uintptr_t low, uintptr_t high, uintptr_t target) {
	auto const protection = PROT_READ | PROT_WRITE | PROT_EXEC;
	auto const flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;

	auto const lowest = alignUp(std::max<uintptr_t>(low, nearPageSize), nearPageSize);
	if (high < nearPageSize) return nullptr;
	auto const highest = alignDown(high - nearPageSize, nearPageSize);
	if (lowest > highest) return nullptr;

	auto tryMap = [&](uintptr_t address) -> void* {
		auto ret = mmap(reinterpret_cast<void*>(address), nearPageSize, protection, flags, -1, 0);
		if (ret == MAP_FAILED) return nullptr;
		auto const mapped = reinterpret_cast<uintptr_t>(ret);
		// kernels before 4.17 ignore MAP_FIXED_NOREPLACE
		if (mapped < low || mapped > high - nearPageSize) {
			munmap(ret, nearPageSize);
			return nullptr;
		}
		return ret;
	};

	std::vector<uintptr_t> candidates;
	auto const ranges = readMappedRanges();
	if (!ranges.empty()) {
		uintptr_t gapStart = 0;
		auto addGap = [&](uintptr_t start, uintptr_t end) {
			if (end <= start || end - start < nearPageSize) return;
			auto const first = std::max(alignUp(start, nearPageSize), lowest);
			auto const last = std::min(alignDown(end - nearPageSize, nearPageSize), highest);
			if (first > last) return;
			auto const closest = std::clamp(alignDown(target, nearPageSize), first, last);
			candidates.push_back(closest);
			auto const other = closest == first ? last : first;
			if (other != closest) candidates.push_back(other);
		};
		for (auto const& range : ranges) {
			if (range.m_start > gapStart) addGap(gapStart, range.m_start);
			gapStart = std::max(gapStart, range.m_end);
		}
		addGap(gapStart, std::numeric_limits<uintptr_t>::max());
	} else { // qemu always provides /proc/self/maps, so i wasn't able to test this
		auto const step = std::max<uintptr_t>(nearPageSize, alignDown((highest - lowest) / maxNearAttempts, nearPageSize));
		auto const center = std::clamp(alignDown(target, nearPageSize), lowest, highest);
		for (uintptr_t offset = 0; candidates.size() < maxNearAttempts; offset += step) {
			bool any = false;
			if (center + offset <= highest) {
				candidates.push_back(center + offset);
				any = true;
			}
			if (offset != 0 && center - lowest >= offset) {
				candidates.push_back(center - offset);
				any = true;
			}
			if (!any) break;
		}
	}

	std::stable_sort(candidates.begin(), candidates.end(), [&](uintptr_t a, uintptr_t b) {
		return distance(a, target) < distance(b, target);
	});
	if (candidates.size() > maxNearAttempts) candidates.resize(maxNearAttempts);

	for (auto const candidate : candidates)
		if (auto ret = tryMap(candidate)) return ret;

	return nullptr;
}

Result<void*> PosixTarget::allocateNearArea(size_t size, void* nearAddress) {
	auto const range = static_cast<uintptr_t>(this->getNearAllocationRange());
	if (range == 0 || size > nearPageSize)
		return this->allocateArea(size);

	auto const target = static_cast<uintptr_t>(this->getRealPtr(nearAddress));
	auto const low = target > range ? target - range : 0;
	auto const high = target < std::numeric_limits<uintptr_t>::max() - range ? target + range : std::numeric_limits<uintptr_t>::max();
	auto const alignedSize = alignUp(size, nearAlignment);

	auto allocateFrom = [&](NearPage& page) -> void* {
		auto const address = page.m_address + page.m_offset;
		if (page.m_size - page.m_offset < alignedSize) return nullptr;
		if (address < low || address > high || high - address < size) return nullptr;
		page.m_offset += alignedSize;
		return reinterpret_cast<void*>(address);
	};

	for (auto& page : m_nearPages)
		if (auto ret = allocateFrom(page)) return Ok(ret);

	if (auto page = this->mapNearPage(low, high, target)) {
		m_nearPages.push_back({reinterpret_cast<uintptr_t>(page), nearPageSize, 0});
		if (auto ret = allocateFrom(m_nearPages.back())) return Ok(ret);
	}

	this->log([&]() {
		std::stringstream ss;
		ss << "No free memory near " << nearAddress;
		return ss.str();
	});
	return this->allocateArea(size);
}

#endif
