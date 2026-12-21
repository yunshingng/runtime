// TTD Replay API analyzer for IIS HTTP_DATA_CHUNK lifetime.
#include <assert.h>
#define DBG_ASSERT(cond) assert(cond)
#include <Formatters.h>
#include <TTD/IReplayEngineStl.h>
#include <ReplayHelpers.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <iostream>
#include <iomanip>
#include <map>
#include <mutex>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <unordered_map>
#include <vector>

using namespace TTD;
using namespace TTD::Replay;

struct PendingOperation
{
    LONG sequence = 0;
    uint64_t handler = 0;
    uint64_t descriptors = 0;
    uint64_t descriptorBytes = 0;
    uint64_t chunkCount = 0;
    uint64_t returnMarker = 0;
    uint64_t postGcMarker = 0;
    uint64_t completionEntryMarker = 0;
    uint64_t completionExitMarker = 0;
    Position returnPosition = Position::Invalid;
    Position postGcPosition = Position::Invalid;
    Position completionEntryPosition = Position::Invalid;
    Position completionExitPosition = Position::Invalid;
};

struct MemoryEvent
{
    uint64_t address = 0;
    uint64_t size = 0;
    DataAccessType access = DataAccessType::Read;
    Position position = Position::Invalid;
    uint32_t threadId = 0;
};

struct ReplayContext
{
    std::mutex mutex;
    std::vector<MemoryEvent> events;
};

static bool TryGetHex(std::string const& line, char const* key, uint64_t& value)
{
    std::regex expression(std::string(key) + R"(=(?:0x)?([0-9a-fA-F]+))");
    std::smatch match;
    if (!std::regex_search(line, match, expression)) return false;
    value = std::stoull(match[1].str(), nullptr, 16);
    return true;
}

static bool TryGetDecimal(std::string const& line, char const* key, uint64_t& value)
{
    std::regex expression(std::string(key) + R"(=(\d+))");
    std::smatch match;
    if (!std::regex_search(line, match, expression)) return false;
    value = std::stoull(match[1].str(), nullptr, 10);
    return true;
}

static std::vector<PendingOperation> LoadPending(std::string const& path)
{
    std::ifstream input(path);
    if (!input) throw std::runtime_error("Cannot open native pending log: " + path);

    std::vector<PendingOperation> operations;
    std::string line;
    while (std::getline(input, line))
    {
        if (line.find("event=PENDING ") == std::string::npos) continue;

        PendingOperation op;
        uint64_t sequence = 0, chunks = 0, elementSize = 0;
        if (!TryGetDecimal(line, "sequence", sequence) ||
            !TryGetHex(line, "handler", op.handler) ||
            !TryGetHex(line, "descriptors", op.descriptors) ||
            !TryGetDecimal(line, "chunks", chunks) ||
            !TryGetDecimal(line, "descriptorSize", elementSize) ||
            !TryGetHex(line, "returnMarker", op.returnMarker) ||
            !TryGetHex(line, "postGcMarker", op.postGcMarker) ||
            !TryGetHex(line, "completionEntryMarker", op.completionEntryMarker) ||
            !TryGetHex(line, "completionExitMarker", op.completionExitMarker))
        {
            throw std::runtime_error("PENDING record lacks TTD marker addresses: " + line);
        }

        op.sequence = static_cast<LONG>(sequence);
        op.chunkCount = chunks;
        op.descriptorBytes = chunks * elementSize;
        operations.push_back(op);
    }

    if (operations.empty()) throw std::runtime_error("No native PENDING records found.");
    return operations;
}

static bool __fastcall MemoryWatchpointCallback(
    uintptr_t contextValue,
    ICursorView::MemoryWatchpointResult const& result,
    IThreadView const* thread) noexcept
{
    auto* context = reinterpret_cast<ReplayContext*>(contextValue);
    if (context == nullptr || thread == nullptr) return false;

    try
    {
        auto const& threadInfo = thread->GetThreadInfo();
        MemoryEvent event;
        event.address = static_cast<uint64_t>(result.Address);
        event.size = result.Size;
        event.access = result.AccessType;
        event.position = thread->GetPosition();
        event.threadId = static_cast<uint32_t>(threadInfo.UniqueId);
        std::lock_guard<std::mutex> lock(context->mutex);
        context->events.push_back(event);
    }
    catch (...)
    {
        // A replay callback must not throw through the TTD runtime.
    }
    return false; // Continue replay after collecting this access.
}

static std::wstring ModuleForPc(IReplayEngineView const& engine, uint64_t pc, Position const& position)
{
    auto const* modules = engine.GetModuleInstanceList();
    const size_t count = engine.GetModuleInstanceCount();

    for (size_t i = 0; i < count; ++i)
    {
        auto const& instance = modules[i];
        if (instance.pModule == nullptr) continue;

        const uint64_t start = static_cast<uint64_t>(instance.pModule->Address);
        const uint64_t end = start + instance.pModule->Size;
        Position const load(instance.LoadTime);
        Position const unload(instance.UnloadTime);

        if (pc >= start && pc < end && position >= load && position < unload)
        {
            return ModuleName(*instance.pModule);
        }
    }
    return L"<unmapped>";
}

static bool InRange(uint64_t address, uint64_t size, uint64_t start, uint64_t end)
{
    const uint64_t accessEnd = address + size;
    return address < end && accessEnd > start;
}

static bool IsWriteAccess(DataAccessType type)
{
    return type == DataAccessType::Write || type == DataAccessType::Overwrite;
}

static std::string AccessName(DataAccessType type)
{
    switch (type)
    {
    case DataAccessType::Read: return "READ";
    case DataAccessType::Write: return "WRITE";
    case DataAccessType::Execute: return "EXECUTE";
    case DataAccessType::Overwrite: return "OVERWRITE";
    case DataAccessType::DataMismatch: return "DATA_MISMATCH";
    default: return "OTHER";
    }
}

int main(int argc, char** argv)
{
    if (argc != 4)
    {
        std::cerr << "Usage: IisTtdReplayAnalyzer <trace.run> <native-pending.log> <output.csv>\n";
        return 2;
    }

    const std::string tracePath = argv[1];
    const std::string nativeLogPath = argv[2];
    const std::string outputPath = argv[3];

    try
    {
        auto operations = LoadPending(nativeLogPath);

        auto [engine, createResult] = MakeReplayEngine();
        if (createResult != 0 || engine == nullptr)
        {
            throw std::runtime_error("MakeReplayEngine failed: " + std::to_string(createResult));
        }
        if (!engine->Initialize(std::filesystem::path(tracePath).wstring().c_str()))
        {
            throw std::runtime_error("TTD Replay API could not initialize the .run trace.");
        }

        UniqueCursor cursor{ engine->NewCursor() };
        if (!cursor) throw std::runtime_error("Failed to create TTD replay cursor.");

        std::set<std::pair<uint64_t, uint64_t>> descriptorRanges;
        std::set<uint64_t> returnMarkers;
        std::set<uint64_t> postGcMarkers;
        std::set<uint64_t> completionEntryMarkers;
        std::set<uint64_t> completionExitMarkers;
        for (auto const& op : operations)
        {
            descriptorRanges.emplace(op.descriptors, op.descriptors + op.descriptorBytes);
            returnMarkers.insert(op.returnMarker);
            postGcMarkers.insert(op.postGcMarker);
            completionEntryMarkers.insert(op.completionEntryMarker);
            completionExitMarkers.insert(op.completionExitMarker);
        }

        // Merge overlapping descriptor intervals before registering watchpoints.
        // Stack addresses are commonly reused between sequential async writes.
        std::vector<std::pair<uint64_t, uint64_t>> mergedDescriptorRanges;
        for (auto const& range : descriptorRanges)
        {
            if (mergedDescriptorRanges.empty() || range.first > mergedDescriptorRanges.back().second)
            {
                mergedDescriptorRanges.emplace_back(range.first, range.second);
            }
            else
            {
                mergedDescriptorRanges.back().second = std::max(mergedDescriptorRanges.back().second, range.second);
            }
        }
        for (auto const& range : mergedDescriptorRanges)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{range.first},
                .Size = range.second - range.first,
                .AccessMask = DataAccessMask::ReadWrite | DataAccessMask::Overwrite
            });
        }

        // Each marker class is one pinned contiguous int[] in the managed process.
        // Use four ranges rather than four watchpoints per operation.
        auto addMarkerRange = [&](std::set<uint64_t> const& markers)
        {
            if (markers.empty()) return;
            const uint64_t first = *markers.begin();
            const uint64_t lastEnd = *markers.rbegin() + sizeof(LONG);
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{first},
                .Size = lastEnd - first,
                .AccessMask = DataAccessMask::Write | DataAccessMask::Overwrite
            });
        };
        addMarkerRange(returnMarkers);
        addMarkerRange(postGcMarkers);
        addMarkerRange(completionEntryMarkers);
        addMarkerRange(completionExitMarkers);

        ReplayContext context;
        cursor->SetMemoryWatchpointCallback(MemoryWatchpointCallback, reinterpret_cast<uintptr_t>(&context));
        cursor->SetEventMask(EventMask::MemoryWatchpoint);
        // Keep sequential ordering, but let TTD filter out segments that cannot access the watched descriptor/marker ranges.
        cursor->SetReplayFlags(ReplayFlags::ReplaySegmentsSequentially);
        cursor->SetPosition(Position::Min);

        std::cout << "TTD_REPLAY_BEGIN operations=" << operations.size()
                  << " watchRanges=" << mergedDescriptorRanges.size()
                  << " markers=" << (returnMarkers.size() + postGcMarkers.size() + completionEntryMarkers.size() + completionExitMarkers.size()) << "\n";

        auto const replayResult = cursor->ReplayForward();
        if (replayResult.StopReason == EventType::Error)
        {
            throw std::runtime_error("TTD Replay API reported an error while replaying the trace.");
        }

        // TTD may report speculative watchpoint events while replaying segments.
        // Deduplicate identical instruction/address/access tuples before correlating
        // markers and counting descriptor accesses.
        std::sort(context.events.begin(), context.events.end(), [](MemoryEvent const& a, MemoryEvent const& b)
        {
            return std::tie(a.position.Sequence, a.position.Steps, a.address, a.size, a.access, a.threadId) <
                   std::tie(b.position.Sequence, b.position.Steps, b.address, b.size, b.access, b.threadId);
        });
        context.events.erase(std::unique(context.events.begin(), context.events.end(), [](MemoryEvent const& a, MemoryEvent const& b)
        {
            return a.position.Sequence == b.position.Sequence &&
                   a.position.Steps == b.position.Steps &&
                   a.address == b.address &&
                   a.size == b.size &&
                   a.access == b.access &&
                   a.threadId == b.threadId;
        }), context.events.end());

        // Marker stores are aligned 32-bit writes at their exact pinned slot address.
        // Index them once; rescanning every TTD event for every marker is quadratic.
        std::set<uint64_t> allMarkerAddresses;
        allMarkerAddresses.insert(returnMarkers.begin(), returnMarkers.end());
        allMarkerAddresses.insert(postGcMarkers.begin(), postGcMarkers.end());
        allMarkerAddresses.insert(completionEntryMarkers.begin(), completionEntryMarkers.end());
        allMarkerAddresses.insert(completionExitMarkers.begin(), completionExitMarkers.end());
        std::unordered_map<uint64_t, std::vector<MemoryEvent const*>> markerEventsByAddress;
        for (auto const& event : context.events)
        {
            if (IsWriteAccess(event.access) && allMarkerAddresses.find(event.address) != allMarkerAddresses.end())
            {
                markerEventsByAddress[event.address].push_back(&event);
            }
        }
        auto markerEvents = [&](uint64_t markerAddress) -> std::vector<MemoryEvent const*> const&
        {
            static const std::vector<MemoryEvent const*> empty;
            auto const found = markerEventsByAddress.find(markerAddress);
            return found == markerEventsByAddress.end() ? empty : found->second;
        };

        size_t completePairs = 0;
        size_t totalDescriptorAccesses = 0;
        size_t descriptorReads = 0;
        size_t descriptorWrites = 0;
        size_t ancmReads = 0;
        size_t ancmWrites = 0;
        size_t preGcReads = 0;
        size_t preGcWrites = 0;
        size_t postGcReads = 0;
        size_t postGcWrites = 0;
        size_t callbackReads = 0;
        size_t callbackWrites = 0;
        size_t ancmPreGcReads = 0;
        size_t ancmPreGcWrites = 0;
        size_t ancmPostGcReads = 0;
        size_t ancmPostGcWrites = 0;
        size_t ancmCallbackReads = 0;
        size_t ancmCallbackWrites = 0;

        std::ofstream output(outputPath, std::ios::out | std::ios::trunc);
        if (!output) throw std::runtime_error("Cannot create output CSV: " + outputPath);
        output << "sequence,branch,chunks,return_sequence,return_step,post_gc_sequence,post_gc_step,completion_entry_sequence,completion_entry_step,completion_exit_sequence,completion_exit_step,access_sequence,access_step,address,size,access,phase,pc,instruction_bytes,descriptor_bytes_at_access,thread_id,module\n";
        UniqueCursor pcCursor{ engine->NewCursor() };
        if (!pcCursor) throw std::runtime_error("Failed to create TTD cursor for instruction attribution.");

        for (auto& op : operations)
        {
            auto returnEvents = markerEvents(op.returnMarker);
            auto postGcEvents = markerEvents(op.postGcMarker);
            auto completionEntryEvents = markerEvents(op.completionEntryMarker);
            auto completionExitEvents = markerEvents(op.completionExitMarker);
            if (returnEvents.empty() || postGcEvents.empty() ||
                completionEntryEvents.empty() || completionExitEvents.empty()) continue;

            MemoryEvent const* ret = returnEvents.front();

            MemoryEvent const* postGc = nullptr;
            for (auto const* event : postGcEvents)
            {
                if (IsWriteAccess(event->access) && event->position > ret->position)
                {
                    if (postGc == nullptr || event->position < postGc->position) postGc = event;
                }
            }
            if (postGc == nullptr) continue;

            MemoryEvent const* completionEntry = nullptr;
            for (auto const* event : completionEntryEvents)
            {
                if (IsWriteAccess(event->access) && event->position > ret->position)
                {
                    if (completionEntry == nullptr || event->position < completionEntry->position) completionEntry = event;
                }
            }
            if (completionEntry == nullptr) continue;

            MemoryEvent const* completionExit = nullptr;
            for (auto const* event : completionExitEvents)
            {
                if (IsWriteAccess(event->access) && event->position > completionEntry->position)
                {
                    if (completionExit == nullptr || event->position < completionExit->position) completionExit = event;
                }
            }
            if (completionExit == nullptr || !(ret->position < postGc->position) ||
                !(postGc->position < completionEntry->position) ||
                !(postGc->position < completionExit->position) ||
                !(ret->position < completionEntry->position) ||
                !(completionEntry->position < completionExit->position)) continue;

            op.returnPosition = ret->position;
            op.postGcPosition = postGc->position;
            op.completionEntryPosition = completionEntry->position;
            op.completionExitPosition = completionExit->position;
            ++completePairs;

            for (auto const& event : context.events)
            {
                // Capture the full managed-return-to-callback-exit interval. The
                // post-GC sub-phase is counted separately because reads there are
                // the strongest evidence of a reclaimed descriptor being consumed.
                if (event.position <= op.returnPosition || event.position >= op.completionExitPosition) continue;
                if (!InRange(event.address, event.size, op.descriptors, op.descriptors + op.descriptorBytes)) continue;
                if (event.access != DataAccessType::Read && !IsWriteAccess(event.access)) continue;

                // Replay callbacks must not query the shared cursor. Resolve PC only
                // after replay, using an independent cursor positioned at this event.
                pcCursor->SetPosition(event.position);
                const uint64_t pc = static_cast<uint64_t>(pcCursor->GetProgramCounter());
                auto FormatBytes = [](uint8_t const* data, size_t count)
                {
                    std::ostringstream byteStream;
                    byteStream << std::hex << std::setfill('0');
                    for (size_t byteIndex = 0; byteIndex < count; ++byteIndex)
                    {
                        if (byteIndex != 0) byteStream << " ";
                        byteStream << std::setw(2) << static_cast<unsigned>(data[byteIndex]);
                    }
                    return byteStream.str();
                };

                std::string instructionBytes;
                const auto codeRange = pcCursor->QueryMemoryRange(GuestAddress{pc}, QueryMemoryPolicy::GloballyAggressive);
                if (codeRange.Memory.Size > 0 && codeRange.Memory.BaseAddress != nullptr)
                {
                    auto const* bytes = static_cast<uint8_t const*>(codeRange.Memory.BaseAddress);
                    const size_t byteCount = static_cast<size_t>(std::min<uint64_t>(16, static_cast<uint64_t>(codeRange.Memory.Size)));
                    instructionBytes = FormatBytes(bytes, byteCount);
                }

                // Preserve descriptor contents at the precise access position so reused
                // addresses can be distinguished from unchanged stale descriptor bytes.
                std::string descriptorBytesAtAccess;
                const auto descriptorRange = pcCursor->QueryMemoryRange(GuestAddress{event.address}, QueryMemoryPolicy::GloballyAggressive);
                if (descriptorRange.Memory.Size > 0 && descriptorRange.Memory.BaseAddress != nullptr)
                {
                    auto const* bytes = static_cast<uint8_t const*>(descriptorRange.Memory.BaseAddress);
                    const size_t byteCount = static_cast<size_t>(std::min<uint64_t>(
                        16, static_cast<uint64_t>(descriptorRange.Memory.Size)));
                    descriptorBytesAtAccess = FormatBytes(bytes, byteCount);
                }
                const auto module = ModuleForPc(*engine, pc, event.position);
                const std::wstring moduleName = module;
                std::string narrowModule;
                narrowModule.reserve(moduleName.size());
                for (wchar_t ch : moduleName)
                {
                    const char ascii = (ch >= 0 && ch <= 0x7f) ? static_cast<char>(ch) : '?';
                    narrowModule.push_back(ascii);
                }
                std::transform(narrowModule.begin(), narrowModule.end(), narrowModule.begin(),
                    [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });

                const char* phase = event.position < op.postGcPosition
                    ? "AFTER_RETURN_BEFORE_POST_GC"
                    : (event.position < op.completionEntryPosition
                        ? "AFTER_POST_GC_BEFORE_CALLBACK"
                        : "IN_CALLBACK");
                output << op.sequence << ","
                       << (op.chunkCount >= 128 ? "heap" : "stack") << ","
                       << op.chunkCount << ","
                       << static_cast<uint64_t>(op.returnPosition.Sequence) << "," << static_cast<uint64_t>(op.returnPosition.Steps) << ","
                       << static_cast<uint64_t>(op.postGcPosition.Sequence) << "," << static_cast<uint64_t>(op.postGcPosition.Steps) << ","
                       << static_cast<uint64_t>(op.completionEntryPosition.Sequence) << "," << static_cast<uint64_t>(op.completionEntryPosition.Steps) << ","
                       << static_cast<uint64_t>(op.completionExitPosition.Sequence) << "," << static_cast<uint64_t>(op.completionExitPosition.Steps) << ","
                       << static_cast<uint64_t>(event.position.Sequence) << "," << static_cast<uint64_t>(event.position.Steps) << ","
                       << "0x" << std::hex << event.address << std::dec << ","
                       << event.size << "," << AccessName(event.access) << "," << phase << ","
                       << "0x" << std::hex << pc << std::dec << ","
                       << "\"" << instructionBytes << "\","
                       << "\"" << descriptorBytesAtAccess << "\","
                       << event.threadId << "," << narrowModule << "\n";

                ++totalDescriptorAccesses;
                const bool isRead = event.access == DataAccessType::Read;
                const bool isWrite = IsWriteAccess(event.access);
                const bool beforeGc = event.position < op.postGcPosition;
                const bool beforeCallback = event.position < op.completionEntryPosition;
                if (isRead) ++descriptorReads;
                if (isWrite) ++descriptorWrites;
                if (beforeGc) {
                    if (isRead) ++preGcReads;
                    if (isWrite) ++preGcWrites;
                } else if (beforeCallback) {
                    if (isRead) ++postGcReads;
                    if (isWrite) ++postGcWrites;
                } else {
                    if (isRead) ++callbackReads;
                    if (isWrite) ++callbackWrites;
                }
                if (narrowModule.find("aspnetcorev2_inprocess") != std::string::npos) {
                    if (isRead) ++ancmReads;
                    if (isWrite) ++ancmWrites;
                    if (beforeGc) {
                        if (isRead) ++ancmPreGcReads;
                        if (isWrite) ++ancmPreGcWrites;
                    } else if (beforeCallback) {
                        if (isRead) ++ancmPostGcReads;
                        if (isWrite) ++ancmPostGcWrites;
                    } else {
                        if (isRead) ++ancmCallbackReads;
                        if (isWrite) ++ancmCallbackWrites;
                    }
                }
            }
        }
        output.close();

        std::cout << "TTD_REPLAY_COMPLETE"
                  << " markerPairs=" << completePairs
                  << " descriptorAccesses=" << totalDescriptorAccesses
                  << " descriptorReads=" << descriptorReads
                  << " descriptorWrites=" << descriptorWrites
                  << " ancmReads=" << ancmReads
                  << " ancmWrites=" << ancmWrites
                  << " preGcReads=" << preGcReads
                  << " preGcWrites=" << preGcWrites
                  << " postGcReads=" << postGcReads
                  << " postGcWrites=" << postGcWrites
                  << " callbackReads=" << callbackReads
                  << " callbackWrites=" << callbackWrites
                  << " ancmPreGcReads=" << ancmPreGcReads
                  << " ancmPreGcWrites=" << ancmPreGcWrites
                  << " ancmPostGcReads=" << ancmPostGcReads
                  << " ancmPostGcWrites=" << ancmPostGcWrites
                  << " ancmCallbackReads=" << ancmCallbackReads
                  << " ancmCallbackWrites=" << ancmCallbackWrites
                  << " output=" << outputPath << "\n";

        return completePairs == 0 ? 3 : 0;
    }
    catch (std::exception const& e)
    {
        std::cerr << "TTD_REPLAY_ANALYSIS_ERROR=" << e.what() << "\n";
        return 1;
    }
}
