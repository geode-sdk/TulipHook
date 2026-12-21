#include "Target.hpp"

using namespace tulip::hook;

Result<void*> Target::allocateArea(size_t size) {
	if (m_remainingOffset < size) {
		GEODE_UNWRAP(this->allocatePage());
	}

	auto ret = reinterpret_cast<uintptr_t>(m_allocatedPage) + m_currentOffset;

	m_remainingOffset -= size;
	m_currentOffset += size;

	return Ok(reinterpret_cast<void*>(ret));
}

Result<void*> Target::allocateNearArea(size_t size, void* nearAddress) {
	return this->allocateArea(size);
}

Result<void*> Target::peekArea() {
	if (m_remainingOffset == 0) {
		GEODE_UNWRAP(this->allocatePage());
	}

	auto ret = reinterpret_cast<uintptr_t>(m_allocatedPage) + m_currentOffset;

	return Ok(reinterpret_cast<void*>(ret));
}

Result<> Target::writeMemory(void* destination, void const* source, size_t size) {
/*
	if (overlapsPatch(destination, size)) {
		return Err(Error(Error::WriteMemoryFail, "Overlaps a previously written patch"));
	}
*/
	std::vector<uint8_t> orig(size);
	std::memcpy(orig.data(), destination, size);

	GEODE_UNWRAP(this->writeMemoryImpl(destination, source, size));

	m_originalBytes.emplace(destination, std::move(orig));
	return Ok();
}

Result<> Target::restoreMemory(void* destination) {
	auto it = m_originalBytes.find(destination);
	if (it == m_originalBytes.end()) {
		return Err(Error(Error::RestoreMemoryFail, "No bytes found for this address"));
	}

	auto const& bytes = it->second;
	GEODE_UNWRAP(this->writeMemoryImpl(destination, bytes.data(), bytes.size()));
	m_originalBytes.erase(it);
	return Ok();
}

bool Target::overlapsPatch(void* destination, size_t size) const {
	auto start = reinterpret_cast<uintptr_t>(destination);
	auto end = start + size;

	auto next = m_originalBytes.lower_bound(destination);
	if (next != m_originalBytes.end() && reinterpret_cast<uintptr_t>(next->first) < end) {
		return true;
	}

	if (next != m_originalBytes.begin()) {
		auto prev = std::prev(next);
		auto prevEnd = reinterpret_cast<uintptr_t>(prev->first) + prev->second.size();
		if (prevEnd > start) return true;
	}

	return false;
}

Result<> Target::writeMemoryImpl(void* destination, void const* source, size_t size) {
	GEODE_UNWRAP_INTO(auto oldProtection, this->getProtection(destination));
	GEODE_UNWRAP(this->protectMemory(destination, size, this->getWritableProtection()));
	auto writeRes = this->rawWriteMemory(destination, source, size);

	if (oldProtection != this->getWritableProtection()) {
		auto protRes = this->protectMemory(destination, size, oldProtection);
		if (writeRes.isOk() && protRes.isErr()) {
			return protRes;
		}
	}

	return writeRes;
}

void Target::closeCapstone() {
#if defined(TULIP_HOOK_X86) || defined(TULIP_HOOK_X64)
	cs_close(&m_capstone);
#endif
	m_capstone = 0;
}

csh Target::getCapstone() {
	return m_capstone;
}

int64_t Target::getRealPtr(void* ptr) {
	return (int64_t)ptr;
}

int64_t Target::getRealPtrAs(void* ptr, void* lookup) {
	return (int64_t)ptr;
}

void Target::registerLogCallback(std::function<void(std::string_view)> callback) {
	m_logCallback = std::move(callback);
}

void Target::log(std::function<std::string()> callback) {
	if (m_logCallback) {
		m_logCallback(callback());
	}
}

void Target::registerFunction(void* address, size_t size, void* runtimeInfo) {
	void* endAddress = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(address) + size);
	m_registeredFunctions[endAddress] = { address, endAddress, runtimeInfo };
}

std::optional<RegisteredFunction> Target::getRegisteredFunction(void* pointer) {
	auto it = m_registeredFunctions.upper_bound(pointer);
	if (it != m_registeredFunctions.end() && it->second.m_address <= pointer && pointer < it->second.m_endAddress) {
		return it->second;
	}
	return std::nullopt;
}
