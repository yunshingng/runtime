// TTD Replay API analyzer for IIS HTTP_DATA_CHUNK lifetime.
#include <assert.h>
#define DBG_ASSERT(cond) assert(cond)
#include <Formatters.h>
#include <TTD/IReplayEngineStl.h>
#include <TTD/IReplayEngineRegisters.h>
#include <ReplayHelpers.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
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
    uint64_t payloadReleaseMarker = 0;
    uint64_t payloadGcCompleteMarker = 0;
    uint64_t payloadPoolReturnMarker = 0;
    Position returnPosition = Position::Invalid;
    Position postGcPosition = Position::Invalid;
    Position completionEntryPosition = Position::Invalid;
    Position completionExitPosition = Position::Invalid;
    Position payloadReleasePosition = Position::Invalid;
    Position payloadGcCompletePosition = Position::Invalid;
    Position payloadPoolReturnPosition = Position::Invalid;
    bool hasCompleteInterval = false;
};

struct ApiCall
{
    LONG sequence = 0;
    uint64_t descriptors = 0;
    uint64_t descriptorBytes = 0;
    uint64_t chunkCount = 0;
    uint64_t descriptorSize = 0;
    uint64_t entryMarker = 0;
    uint64_t exitMarker = 0;
    Position entryPosition = Position::Invalid;
    Position exitPosition = Position::Invalid;
    uint32_t entryThreadId = 0;
    uint32_t exitThreadId = 0;
    bool hasInterval = false;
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

static std::vector<PendingOperation> LoadPending(std::string const& path, size_t& skippedTruncatedFinalRecords)
{
    std::ifstream input(path);
    if (!input) throw std::runtime_error("Cannot open native pending log: " + path);

    skippedTruncatedFinalRecords = 0;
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
            !TryGetHex(line, "completionExitMarker", op.completionExitMarker) ||
            !TryGetHex(line, "payloadReleaseMarker", op.payloadReleaseMarker) ||
            !TryGetHex(line, "payloadGcCompleteMarker", op.payloadGcCompleteMarker) ||
            !TryGetHex(line, "payloadPoolReturnMarker", op.payloadPoolReturnMarker))
        {
            // Console/file teardown can truncate the very last record. Keep all
            // preceding complete records, but never accept a malformed mid-file row.
            if (input.eof())
            {
                ++skippedTruncatedFinalRecords;
                continue;
            }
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

static std::vector<ApiCall> LoadApiCalls(std::string const& path)
{
    std::ifstream input(path);
    if (!input) throw std::runtime_error("Cannot open API-call log: " + path);

    std::vector<ApiCall> calls;
    std::string line;
    while (std::getline(input, line))
    {
        if (line.find("IIS-NATIVE-API-CALL event=CALL ") == std::string::npos) continue;

        ApiCall call;
        uint64_t sequence = 0;
        if (!TryGetDecimal(line, "sequence", sequence) ||
            !TryGetHex(line, "descriptors", call.descriptors) ||
            !TryGetDecimal(line, "chunks", call.chunkCount) ||
            !TryGetDecimal(line, "descriptorSize", call.descriptorSize) ||
            !TryGetHex(line, "entryMarker", call.entryMarker) ||
            !TryGetHex(line, "exitMarker", call.exitMarker))
        {
            throw std::runtime_error("Malformed IIS-NATIVE-API-CALL record: " + line);
        }

        call.sequence = static_cast<LONG>(sequence);
        call.descriptorBytes = call.chunkCount * call.descriptorSize;
        calls.push_back(call);
    }

    return calls;
}

struct PayloadRange
{
    LONG sequence = 0;
    uint64_t index = 0;
    uint64_t address = 0;
    uint64_t length = 0;
};

static std::vector<PayloadRange> LoadPayloadRanges(std::string const& path)
{
    std::ifstream input(path);
    if (!input) throw std::runtime_error("Cannot open pBuffer range log: " + path);

    std::vector<PayloadRange> ranges;
    std::string line;
    while (std::getline(input, line))
    {
        if (line.find("IIS-NATIVE-PBUFFER-RANGE ") == std::string::npos) continue;

        PayloadRange range;
        uint64_t sequence = 0;
        if (!TryGetDecimal(line, "sequence", sequence) ||
            !TryGetDecimal(line, "index", range.index) ||
            !TryGetHex(line, "address", range.address) ||
            !TryGetDecimal(line, "length", range.length))
            throw std::runtime_error("Malformed IIS-NATIVE-PBUFFER-RANGE record: " + line);

        range.sequence = static_cast<LONG>(sequence);
        if (range.address == 0 || range.length == 0)
            throw std::runtime_error("Null or empty pBuffer range: " + line);
        ranges.push_back(range);
    }
    return ranges;
}

struct PayloadEventAttribution
{
    std::string module;
    std::string instructionBytes;
    std::string activeApiSequences;
    uint64_t callerReturnAddress = 0;
    std::string callerModule;
    std::string frameChain;
    std::set<LONG> ownersBeforeManagedReturn;
    std::set<LONG> ownersBeforeRelease;
    std::set<LONG> ownersAfterRelease;
    std::set<LONG> ownersAfterGc;
    std::set<LONG> ownersAfterCompletionExit;
    std::set<LONG> ownersAfterPoolReturn;
};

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

static std::string ModuleForPcAscii(IReplayEngineView const& engine, uint64_t pc, Position const& position)
{
    const std::wstring module = ModuleForPc(engine, pc, position);
    std::string result;
    result.reserve(module.size());
    for (wchar_t ch : module)
        result.push_back((ch >= 0 && ch <= 0x7f) ? static_cast<char>(ch) : '?');
    return result;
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
        size_t skippedTruncatedFinalRecords = 0;
        auto operations = LoadPending(nativeLogPath, skippedTruncatedFinalRecords);
        auto apiCalls = LoadApiCalls(nativeLogPath);
        auto payloadRanges = LoadPayloadRanges(nativeLogPath);
        std::cout << "TTD_REPLAY_PBUFFER_RANGES=" << payloadRanges.size() << "\n";
        if (payloadRanges.empty()) throw std::runtime_error("No IIS-NATIVE-PBUFFER-RANGE records found.");
        std::cout << "TTD_REPLAY_SKIPPED_TRUNCATED_FINAL_PENDING=" << skippedTruncatedFinalRecords << "\n";
        std::cout << "TTD_REPLAY_API_CALL_RECORDS=" << apiCalls.size() << "\n";
        if (apiCalls.empty())
        {
            throw std::runtime_error("No IIS-NATIVE-API-CALL records found; cannot disambiguate stack reuse.");
        }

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
        std::set<uint64_t> payloadReleaseMarkers;
        std::set<uint64_t> payloadGcCompleteMarkers;
        std::set<uint64_t> payloadPoolReturnMarkers;
        std::set<uint64_t> apiEntryMarkers;
        std::set<uint64_t> apiExitMarkers;
        for (auto const& op : operations)
        {
            descriptorRanges.emplace(op.descriptors, op.descriptors + op.descriptorBytes);
            returnMarkers.insert(op.returnMarker);
            postGcMarkers.insert(op.postGcMarker);
            completionEntryMarkers.insert(op.completionEntryMarker);
            completionExitMarkers.insert(op.completionExitMarker);
            payloadReleaseMarkers.insert(op.payloadReleaseMarker);
            payloadGcCompleteMarkers.insert(op.payloadGcCompleteMarker);
            payloadPoolReturnMarkers.insert(op.payloadPoolReturnMarker);
        }
        for (auto const& payload : payloadRanges)
            descriptorRanges.emplace(payload.address, payload.address + payload.length);
        for (auto const& call : apiCalls)
        {
            descriptorRanges.emplace(call.descriptors, call.descriptors + call.descriptorBytes);
            apiEntryMarkers.insert(call.entryMarker);
            apiExitMarkers.insert(call.exitMarker);
        }

        for (auto const& range : descriptorRanges)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{range.first},
                .Size = range.second - range.first,
                .AccessMask = DataAccessMask::ReadWrite | DataAccessMask::Overwrite
            });
        }
        for (uint64_t address : returnMarkers)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{address},
                .Size = sizeof(LONG),
                .AccessMask = DataAccessMask::Write | DataAccessMask::Overwrite
            });
        }
        for (uint64_t address : postGcMarkers)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{address},
                .Size = sizeof(LONG),
                .AccessMask = DataAccessMask::Write | DataAccessMask::Overwrite
            });
        }
        for (uint64_t address : completionEntryMarkers)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{address},
                .Size = sizeof(LONG),
                .AccessMask = DataAccessMask::Write | DataAccessMask::Overwrite
            });
        }
        for (uint64_t address : completionExitMarkers)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{address},
                .Size = sizeof(LONG),
                .AccessMask = DataAccessMask::Write | DataAccessMask::Overwrite
            });
        }
        for (uint64_t address : payloadReleaseMarkers)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{address}, .Size = sizeof(LONG),
                .AccessMask = DataAccessMask::Write | DataAccessMask::Overwrite
            });
        }
        for (uint64_t address : payloadGcCompleteMarkers)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{address}, .Size = sizeof(LONG),
                .AccessMask = DataAccessMask::Write | DataAccessMask::Overwrite
            });
        }
        for (uint64_t address : payloadPoolReturnMarkers)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{address}, .Size = sizeof(LONG),
                .AccessMask = DataAccessMask::Write | DataAccessMask::Overwrite
            });
        }
        for (uint64_t address : apiEntryMarkers)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{address},
                .Size = sizeof(LONG),
                .AccessMask = DataAccessMask::Write | DataAccessMask::Overwrite
            });
        }
        for (uint64_t address : apiExitMarkers)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{address},
                .Size = sizeof(LONG),
                .AccessMask = DataAccessMask::Write | DataAccessMask::Overwrite
            });
        }

        ReplayContext context;
        cursor->SetMemoryWatchpointCallback(MemoryWatchpointCallback, reinterpret_cast<uintptr_t>(&context));
        cursor->SetEventMask(EventMask::MemoryWatchpoint);
        // Keep sequential ordering, but let TTD filter out segments that cannot access the watched descriptor/marker ranges.
        cursor->SetReplayFlags(ReplayFlags::ReplaySegmentsSequentially);
        cursor->SetPosition(Position::Min);

        std::cout << "TTD_REPLAY_BEGIN operations=" << operations.size()
                  << " watchRanges=" << descriptorRanges.size()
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

        auto markerEvents = [&](uint64_t markerAddress)
        {
            std::vector<MemoryEvent const*> matching;
            const uint64_t markerEnd = markerAddress + sizeof(LONG);
            for (auto const& event : context.events)
            {
                if (IsWriteAccess(event.access) &&
                    (event.address == markerAddress ||
                     InRange(event.address, event.size, markerAddress, markerEnd)))
                {
                    matching.push_back(&event);
                }
            }
            return matching;
        };

        size_t apiCallPairs = 0;
        const auto apiOutputPath = std::filesystem::path(outputPath).parent_path() / "api-calls.csv";
        std::ofstream apiOutput(apiOutputPath, std::ios::out | std::ios::trunc);
        if (!apiOutput) throw std::runtime_error("Cannot create API-call output CSV: " + apiOutputPath.string());
        apiOutput << "sequence,descriptor_base,descriptor_bytes,chunks,descriptor_size,entry_sequence,entry_step,entry_thread_id,exit_sequence,exit_step,exit_thread_id,has_interval\n";

        for (auto& call : apiCalls)
        {
            auto entryEvents = markerEvents(call.entryMarker);
            auto exitEvents = markerEvents(call.exitMarker);
            MemoryEvent const* entry = nullptr;
            for (auto const* event : entryEvents)
            {
                if (entry == nullptr || event->position < entry->position) entry = event;
            }

            MemoryEvent const* exit = nullptr;
            if (entry != nullptr)
            {
                for (auto const* event : exitEvents)
                {
                    if (event->position > entry->position &&
                        (exit == nullptr || event->position < exit->position))
                    {
                        exit = event;
                    }
                }
            }

            if (entry != nullptr && exit != nullptr && entry->position < exit->position)
            {
                call.entryPosition = entry->position;
                call.exitPosition = exit->position;
                call.entryThreadId = entry->threadId;
                call.exitThreadId = exit->threadId;
                call.hasInterval = true;
                ++apiCallPairs;
            }

            apiOutput << call.sequence << ","
                      << "0x" << std::hex << call.descriptors << std::dec << ","
                      << call.descriptorBytes << ","
                      << call.chunkCount << ","
                      << call.descriptorSize << ",";
            if (call.hasInterval)
            {
                apiOutput << static_cast<uint64_t>(call.entryPosition.Sequence) << ","
                          << static_cast<uint64_t>(call.entryPosition.Steps) << ","
                          << call.entryThreadId << ","
                          << static_cast<uint64_t>(call.exitPosition.Sequence) << ","
                          << static_cast<uint64_t>(call.exitPosition.Steps) << ","
                          << call.exitThreadId << ",true\n";
            }
            else
            {
                apiOutput << ",,,,,,false\n";
            }
        }
        apiOutput.close();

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
        output << "sequence,branch,chunks,return_sequence,return_step,post_gc_sequence,post_gc_step,completion_entry_sequence,completion_entry_step,completion_exit_sequence,completion_exit_step,access_sequence,access_step,address,size,access,phase,pc,instruction_bytes,descriptor_bytes_at_access,descriptor_offset,chunk_index,field_offset,rax,rbx,rcx,rdx,rsi,rdi,rbp,rsp,r8,r9,r10,r11,r12,r13,r14,r15,thread_id,module,active_api_call_count,active_api_call_sequences,stack_snapshot_128\n";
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
            MemoryEvent const* payloadRelease = nullptr;
            for (auto const* event : markerEvents(op.payloadReleaseMarker))
            {
                if (event->position > completionEntry->position &&
                    (payloadRelease == nullptr || event->position < payloadRelease->position)) payloadRelease = event;
            }
            MemoryEvent const* payloadGcComplete = nullptr;
            MemoryEvent const* payloadPoolReturn = nullptr;
            if (payloadRelease != nullptr)
            {
                for (auto const* event : markerEvents(op.payloadGcCompleteMarker))
                {
                    if (event->position > payloadRelease->position &&
                        (payloadGcComplete == nullptr || event->position < payloadGcComplete->position)) payloadGcComplete = event;
                }
            }
            if (payloadGcComplete != nullptr)
            {
                for (auto const* event : markerEvents(op.payloadPoolReturnMarker))
                {
                    if (event->position > payloadGcComplete->position &&
                        (payloadPoolReturn == nullptr || event->position < payloadPoolReturn->position)) payloadPoolReturn = event;
                }
            }
            if (payloadRelease == nullptr || payloadGcComplete == nullptr || payloadPoolReturn == nullptr ||
                !(completionEntry->position < payloadRelease->position) ||
                !(payloadRelease->position < completionExit->position) ||
                !(completionExit->position < payloadGcComplete->position) ||
                !(payloadGcComplete->position < payloadPoolReturn->position)) continue;

            op.completionExitPosition = completionExit->position;
            op.payloadReleasePosition = payloadRelease->position;
            op.payloadGcCompletePosition = payloadGcComplete->position;
            op.payloadPoolReturnPosition = payloadPoolReturn->position;
            op.hasCompleteInterval = true;
            ++completePairs;

            for (auto const& event : context.events)
            {
                // Capture the full managed-return-to-callback-exit interval. The
                // post-GC sub-phase is counted separately because reads there are
                // the strongest evidence of a reclaimed descriptor being consumed.
                if (event.position <= op.returnPosition) continue;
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
                std::vector<uint8_t> instructionBuffer;
                instructionBuffer.reserve(16);
                // The first QueryMemoryRange can end at a mapping boundary in the
                // middle of an instruction. Continue at the next address so TTD
                // captures the full opcode/ModRM bytes needed for reliable decoding.
                while (instructionBuffer.size() < 16)
                {
                    const uint64_t nextAddress = pc + instructionBuffer.size();
                    const auto codeRange = pcCursor->QueryMemoryRange(
                        GuestAddress{nextAddress}, QueryMemoryPolicy::GloballyAggressive);
                    if (codeRange.Memory.Size == 0 || codeRange.Memory.BaseAddress == nullptr) break;
                    const size_t remaining = 16 - instructionBuffer.size();
                    const size_t byteCount = static_cast<size_t>(std::min<uint64_t>(
                        remaining, static_cast<uint64_t>(codeRange.Memory.Size)));
                    auto const* bytes = static_cast<uint8_t const*>(codeRange.Memory.BaseAddress);
                    instructionBuffer.insert(instructionBuffer.end(), bytes, bytes + byteCount);
                    if (byteCount == 0) break;
                }
                if (!instructionBuffer.empty())
                {
                    instructionBytes = FormatBytes(instructionBuffer.data(), instructionBuffer.size());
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

                // Capture the live instruction register state. For x64, AMD64_CONTEXT
                // exposes RDX (base register for MOV r8d,[rdx]) and RSP (current stack).
                RegisterContext const registerContext = pcCursor->GetCrossPlatformContext();
                auto const* x64Context = reinterpret_cast<AMD64_CONTEXT const*>(&registerContext);
                const uint64_t rax = static_cast<uint64_t>(x64Context->Rax);
                const uint64_t rbx = static_cast<uint64_t>(x64Context->Rbx);
                const uint64_t rcx = static_cast<uint64_t>(x64Context->Rcx);
                const uint64_t rdx = static_cast<uint64_t>(x64Context->Rdx);
                const uint64_t rsi = static_cast<uint64_t>(x64Context->Rsi);
                const uint64_t rdi = static_cast<uint64_t>(x64Context->Rdi);
                const uint64_t rbp = static_cast<uint64_t>(x64Context->Rbp);
                const uint64_t rsp = static_cast<uint64_t>(x64Context->Rsp);
                std::string stackSnapshotAtAccess;
                if (rsp != 0)
                {
                    const auto stackRange = pcCursor->QueryMemoryRange(
                        GuestAddress{rsp}, QueryMemoryPolicy::GloballyAggressive);
                    if (stackRange.Memory.Size > 0 && stackRange.Memory.BaseAddress != nullptr)
                    {
                        const size_t stackByteCount = static_cast<size_t>(std::min<uint64_t>(
                            128, static_cast<uint64_t>(stackRange.Memory.Size)));
                        stackSnapshotAtAccess = FormatBytes(
                            static_cast<uint8_t const*>(stackRange.Memory.BaseAddress), stackByteCount);
                    }
                }
                const uint64_t r8 = static_cast<uint64_t>(x64Context->R8);
                const uint64_t r9 = static_cast<uint64_t>(x64Context->R9);
                const uint64_t r10 = static_cast<uint64_t>(x64Context->R10);
                const uint64_t r11 = static_cast<uint64_t>(x64Context->R11);
                const uint64_t r12 = static_cast<uint64_t>(x64Context->R12);
                const uint64_t r13 = static_cast<uint64_t>(x64Context->R13);
                const uint64_t r14 = static_cast<uint64_t>(x64Context->R14);
                const uint64_t r15 = static_cast<uint64_t>(x64Context->R15);
                const uint64_t descriptorOffset = event.address - op.descriptors;
                const uint64_t chunkIndex = descriptorOffset / 32;
                const uint64_t fieldOffset = descriptorOffset % 32;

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

                std::vector<LONG> activeApiCallSequences;
                for (auto const& call : apiCalls)
                {
                    if (!call.hasInterval) continue;
                    // IIS may consume the descriptors on a worker thread while the
                    // originating WriteChunks call is still in progress. Correlate by
                    // global TTD time and exact descriptor address range, not by TID.
                    if (event.position < call.entryPosition || !(event.position < call.exitPosition)) continue;
                    if (!InRange(event.address, event.size, call.descriptors, call.descriptors + call.descriptorBytes)) continue;
                    activeApiCallSequences.push_back(call.sequence);
                }
                std::ostringstream activeApiCallList;
                for (size_t apiIndex = 0; apiIndex < activeApiCallSequences.size(); ++apiIndex)
                {
                    if (apiIndex != 0) activeApiCallList << ";";
                    activeApiCallList << activeApiCallSequences[apiIndex];
                }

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
                       << "0x" << std::hex << descriptorOffset << std::dec << ","
                       << chunkIndex << "," << fieldOffset << ","
                       << "0x" << std::hex << rax << ","
                       << "0x" << std::hex << rbx << ","
                       << "0x" << std::hex << rcx << ","
                       << "0x" << std::hex << rdx << ","
                       << "0x" << std::hex << rsi << ","
                       << "0x" << std::hex << rdi << ","
                       << "0x" << std::hex << rbp << ","
                       << "0x" << std::hex << rsp << ","
                       << "0x" << std::hex << r8 << ","
                       << "0x" << std::hex << r9 << ","
                       << "0x" << std::hex << r10 << ","
                       << "0x" << std::hex << r11 << ","
                       << "0x" << std::hex << r12 << ","
                       << "0x" << std::hex << r13 << ","
                       << "0x" << std::hex << r14 << ","
                       << "0x" << std::hex << r15 << std::dec << ","
                       << event.threadId << "," << narrowModule << "," << activeApiCallSequences.size() << "," << "\"" << activeApiCallList.str() << "\"," << "\"" << stackSnapshotAtAccess << "\"\n";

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

        const auto pbufferOutputPath = std::filesystem::path(outputPath).parent_path() / "pbuffer-accesses.csv";
        std::ofstream pbufferOutput(pbufferOutputPath, std::ios::out | std::ios::trunc);
        if (!pbufferOutput) throw std::runtime_error("Cannot create pBuffer output CSV: " + pbufferOutputPath.string());
        pbufferOutput << "owner_sequence,buffer_index,buffer_base,buffer_length,access_sequence,access_step,address,size,access,phase,pc,instruction_bytes,module,thread_id,active_api_call_count,active_api_call_sequences,rax,rbx,rcx,rdx,rsi,rdi,rbp,rsp,r8,r9,r10,r11,r12,r13,r14,r15,stack_snapshot_128\n";

        size_t pbufferAccesses = 0, pbufferReads = 0, pbufferWrites = 0;
        size_t nativeReadsAfterReleaseRows = 0, nativeReadsAfterGcRows = 0, nativeReadsAfterPoolReturnRows = 0, payloadOperationsPaired = 0;
        std::set<std::tuple<uint64_t,uint64_t,uint64_t,uint64_t,uint64_t>> uniqueNativeReadsAfterRelease;
        std::set<std::tuple<uint64_t,uint64_t,uint64_t,uint64_t,uint64_t>> uniqueNativeReadsAfterGc;
        std::set<std::tuple<uint64_t,uint64_t,uint64_t,uint64_t,uint64_t>> uniqueNativeReadsAfterPoolReturn;
        std::set<std::tuple<uint64_t,uint64_t,uint64_t,uint64_t,uint64_t>> uniqueUnmappedReadsAfterRelease;
        std::set<std::tuple<uint64_t,uint64_t,uint64_t,uint64_t,uint64_t>> uniqueUnmappedReadsAfterPoolReturn;
        using PayloadEventKey = std::tuple<uint64_t,uint64_t,uint64_t,uint64_t,int,uint32_t,uint64_t>;
        std::map<PayloadEventKey, PayloadEventAttribution> eventAttributions;

        auto FormatInstructionBytes = [](uint8_t const* data, size_t count)
        {
            std::ostringstream stream;
            stream << std::hex << std::setfill('0');
            for (size_t i = 0; i < count; ++i)
            {
                if (i != 0) stream << " ";
                stream << std::setw(2) << static_cast<unsigned>(data[i]);
            }
            return stream.str();
        };

        // Several writes reuse the same pinned-pool blocks. Group identical
        // address/length ranges so TTD events are replayed once per unique range,
        // then attach each event to every operation that owned that range.
        std::map<std::pair<uint64_t,uint64_t>, std::vector<PayloadRange>> payloadOwnersByRange;
        for (auto const& payload : payloadRanges)
        {
            payloadOwnersByRange[{payload.address, payload.length}].push_back(payload);
        }

        for (auto const& rangeEntry : payloadOwnersByRange)
        {
            const uint64_t payloadBase = rangeEntry.first.first;
            const uint64_t payloadLength = rangeEntry.first.second;
            const uint64_t payloadEnd = payloadBase + payloadLength;

            for (auto const& event : context.events)
            {
                if (!InRange(event.address, event.size, payloadBase, payloadEnd)) continue;
                if (event.access != DataAccessType::Read && !IsWriteAccess(event.access)) continue;

                pcCursor->SetPosition(event.position);
                const uint64_t pc = static_cast<uint64_t>(pcCursor->GetProgramCounter());
                const auto module = ModuleForPc(*engine, pc, event.position);
                std::string narrowModule;
                narrowModule.reserve(module.size());
                for (wchar_t ch : module)
                    narrowModule.push_back((ch >= 0 && ch <= 0x7f) ? static_cast<char>(ch) : '?');
                std::transform(narrowModule.begin(), narrowModule.end(), narrowModule.begin(),
                    [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });

                std::string instructionBytes;
                const auto instructionRange = pcCursor->QueryMemoryRange(
                    GuestAddress{pc}, QueryMemoryPolicy::GloballyAggressive);
                if (instructionRange.Memory.Size > 0 && instructionRange.Memory.BaseAddress != nullptr)
                {
                    const size_t count = static_cast<size_t>(std::min<uint64_t>(
                        16, static_cast<uint64_t>(instructionRange.Memory.Size)));
                    instructionBytes = FormatInstructionBytes(
                        static_cast<uint8_t const*>(instructionRange.Memory.BaseAddress), count);
                }

                RegisterContext const registerContext = pcCursor->GetCrossPlatformContext();
                auto const* x64Context = reinterpret_cast<AMD64_CONTEXT const*>(&registerContext);
                std::string pbufferStackSnapshot;
                uint64_t callerReturnAddress = 0;
                std::string callerModule = "<unmapped>";
                std::ostringstream frameChain;
                const uint64_t pbufferRsp = static_cast<uint64_t>(x64Context->Rsp);
                if (pbufferRsp != 0)
                {
                    const auto stackRange = pcCursor->QueryMemoryRange(
                        GuestAddress{pbufferRsp}, QueryMemoryPolicy::GloballyAggressive);
                    if (stackRange.Memory.Size > 0 && stackRange.Memory.BaseAddress != nullptr)
                    {
                        const size_t stackByteCount = static_cast<size_t>(std::min<uint64_t>(
                            128, static_cast<uint64_t>(stackRange.Memory.Size)));
                        pbufferStackSnapshot = FormatInstructionBytes(
                            static_cast<uint8_t const*>(stackRange.Memory.BaseAddress), stackByteCount);
                        if (stackRange.Memory.Size >= sizeof(uint64_t))
                        {
                            std::memcpy(&callerReturnAddress, stackRange.Memory.BaseAddress, sizeof(uint64_t));
                            if (callerReturnAddress != 0)
                                callerModule = ModuleForPcAscii(*engine, callerReturnAddress, event.position);
                        }
                    }
                }

                // Also record a best-effort RBP frame chain. Optimized/JIT code may
                // omit frame pointers, so these entries are diagnostic only.
                uint64_t framePointer = static_cast<uint64_t>(x64Context->Rbp);
                for (size_t depth = 0; depth < 6 && framePointer != 0; ++depth)
                {
                    const auto frameRange = pcCursor->QueryMemoryRange(
                        GuestAddress{framePointer}, QueryMemoryPolicy::GloballyAggressive);
                    if (frameRange.Memory.Size < sizeof(uint64_t) * 2 ||
                        frameRange.Memory.BaseAddress == nullptr) break;
                    uint64_t previousFrame = 0, returnAddress = 0;
                    std::memcpy(&previousFrame, frameRange.Memory.BaseAddress, sizeof(uint64_t));
                    std::memcpy(&returnAddress,
                        static_cast<uint8_t const*>(frameRange.Memory.BaseAddress) + sizeof(uint64_t),
                        sizeof(uint64_t));
                    if (returnAddress != 0)
                    {
                        if (depth != 0) frameChain << ";";
                        frameChain << "0x" << std::hex << returnAddress << "@"
                                   << ModuleForPcAscii(*engine, returnAddress, event.position);
                    }
                    if (previousFrame <= framePointer || previousFrame - framePointer > 0x100000) break;
                    framePointer = previousFrame;
                }

                std::vector<LONG> activeApiSequences;
                for (auto const& call : apiCalls)
                {
                    if (!call.hasInterval) continue;
                    if (event.position >= call.entryPosition && event.position < call.exitPosition)
                        activeApiSequences.push_back(call.sequence);
                }
                std::ostringstream activeApiList;
                for (size_t i = 0; i < activeApiSequences.size(); ++i)
                {
                    if (i != 0) activeApiList << ";";
                    activeApiList << activeApiSequences[i];
                }

                const PayloadEventKey eventKey{
                    static_cast<uint64_t>(event.position.Sequence),
                    static_cast<uint64_t>(event.position.Steps),
                    event.address,
                    event.size,
                    static_cast<int>(event.access),
                    event.threadId,
                    pc
                };
                auto& attribution = eventAttributions[eventKey];
                attribution.module = narrowModule;
                attribution.instructionBytes = instructionBytes;
                attribution.activeApiSequences = activeApiList.str();
                attribution.callerReturnAddress = callerReturnAddress;
                attribution.callerModule = callerModule;
                attribution.frameChain = frameChain.str();

                const bool nativeModule =
                    narrowModule.find("iiscore.dll") != std::string::npos ||
                    narrowModule.find("aspnetcorev2.dll") != std::string::npos ||
                    narrowModule.find("aspnetcorev2_inprocess.dll") != std::string::npos ||
                    narrowModule.find("w3core.dll") != std::string::npos ||
                    narrowModule.find("httpapi.dll") != std::string::npos ||
                    narrowModule.find("webengine.dll") != std::string::npos ||
                    narrowModule.find("webengine4.dll") != std::string::npos;

                for (auto const& payload : rangeEntry.second)
                {
                    auto op = std::find_if(operations.begin(), operations.end(), [&](PendingOperation const& candidate)
                    {
                        return candidate.sequence == payload.sequence;
                    });
                    if (op == operations.end() || !op->hasCompleteInterval) continue;

                    const char* phase = event.position < op->returnPosition
                        ? "BEFORE_MANAGED_RETURN"
                        : (event.position < op->postGcPosition
                            ? "AFTER_RETURN_BEFORE_POST_GC"
                            : (event.position < op->completionEntryPosition
                                ? "AFTER_POST_GC_BEFORE_COMPLETION"
                                : (event.position < op->payloadReleasePosition
                                    ? "IN_COMPLETION_BEFORE_RESOURCE_RELEASE"
                                    : (event.position < op->completionExitPosition
                                        ? "AFTER_RELEASE_BEFORE_COMPLETION_EXIT"
                                        : (event.position < op->payloadGcCompletePosition
                                            ? "AFTER_COMPLETION_EXIT_BEFORE_OWNER_GC"
                                            : (event.position < op->payloadPoolReturnPosition
                                                ? "AFTER_COMPLETION_EXIT_BEFORE_POOL_RETURN"
                                                : "AFTER_POOL_RETURN"))))));

                    const std::string phaseName(phase);
                    const bool afterRelease = phaseName == "AFTER_RELEASE_BEFORE_COMPLETION_EXIT" ||
                        phaseName == "AFTER_COMPLETION_EXIT_BEFORE_OWNER_GC" ||
                        phaseName == "AFTER_OWNER_GC" ||
                        phaseName == "AFTER_COMPLETION_EXIT_BEFORE_POOL_RETURN" ||
                        phaseName == "AFTER_POOL_RETURN";
                    const bool afterGc = phaseName == "AFTER_OWNER_GC" || phaseName == "AFTER_COMPLETION_EXIT_BEFORE_POOL_RETURN" || phaseName == "AFTER_POOL_RETURN";
                    const bool afterPoolReturn = phaseName == "AFTER_POOL_RETURN";
                    const bool afterCompletionExit = phaseName == "AFTER_COMPLETION_EXIT_BEFORE_OWNER_GC" ||
                        phaseName == "AFTER_OWNER_GC" ||
                        phaseName == "AFTER_COMPLETION_EXIT_BEFORE_POOL_RETURN" ||
                        phaseName == "AFTER_POOL_RETURN";
                    if (!afterRelease)
                        attribution.ownersBeforeRelease.insert(payload.sequence);

                    pbufferOutput << std::dec << payload.sequence << "," << payload.index << ","
                        << "0x" << std::hex << payload.address << std::dec << "," << payload.length << ","
                        << static_cast<uint64_t>(event.position.Sequence) << ","
                        << static_cast<uint64_t>(event.position.Steps) << ","
                        << "0x" << std::hex << event.address << std::dec << "," << event.size << ","
                        << AccessName(event.access) << "," << phaseName << ","
                        << "0x" << std::hex << pc << std::dec << ","
                        << "\"" << instructionBytes << "\","
                        << narrowModule << "," << event.threadId << ","
                        << activeApiSequences.size() << ",\"" << activeApiList.str() << "\","
                        << "0x" << std::hex << static_cast<uint64_t>(x64Context->Rax) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->Rbx) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->Rcx) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->Rdx) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->Rsi) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->Rdi) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->Rbp) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->Rsp) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->R8) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->R9) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->R10) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->R11) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->R12) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->R13) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->R14) << ","
                        << "0x" << static_cast<uint64_t>(x64Context->R15) << ","
                        << "\"" << pbufferStackSnapshot << "\"\n";

                    ++pbufferAccesses;
                    if (event.access == DataAccessType::Read)
                    {
                        ++pbufferReads;
                        if (afterRelease)
                        {
                            attribution.ownersAfterRelease.insert(payload.sequence);
                            if (nativeModule)
                            {
                                ++nativeReadsAfterReleaseRows;
                                uniqueNativeReadsAfterRelease.emplace(
                                    static_cast<uint64_t>(event.position.Sequence),
                                    static_cast<uint64_t>(event.position.Steps),
                                    event.address, event.size, event.threadId);
                            }
                            if (narrowModule == "<unmapped>")
                            {
                                uniqueUnmappedReadsAfterRelease.emplace(
                                    static_cast<uint64_t>(event.position.Sequence),
                                    static_cast<uint64_t>(event.position.Steps),
                                    event.address, event.size, event.threadId);
                            }
                        }
                        if (afterPoolReturn)
                        {
                            if (nativeModule)
                            {
                                ++nativeReadsAfterPoolReturnRows;
                                uniqueNativeReadsAfterPoolReturn.emplace(
                                    static_cast<uint64_t>(event.position.Sequence),
                                    static_cast<uint64_t>(event.position.Steps),
                                    event.address, event.size, event.threadId);
                            }
                            if (narrowModule == "<unmapped>")
                            {
                                uniqueUnmappedReadsAfterPoolReturn.emplace(
                                    static_cast<uint64_t>(event.position.Sequence),
                                    static_cast<uint64_t>(event.position.Steps),
                                    event.address, event.size, event.threadId);
                            }
                        }
                        if (afterGc)
                        {
                            attribution.ownersAfterGc.insert(payload.sequence);
                            if (nativeModule)
                            {
                                ++nativeReadsAfterGcRows;
                                uniqueNativeReadsAfterGc.emplace(
                                    static_cast<uint64_t>(event.position.Sequence),
                                    static_cast<uint64_t>(event.position.Steps),
                                    event.address, event.size, event.threadId);
                            }
                        }
                        if (phaseName == "BEFORE_MANAGED_RETURN")
                            attribution.ownersBeforeManagedReturn.insert(payload.sequence);
                        if (afterCompletionExit)
                            attribution.ownersAfterCompletionExit.insert(payload.sequence);
                        if (afterPoolReturn)
                            attribution.ownersAfterPoolReturn.insert(payload.sequence);
                        if (afterPoolReturn)
                            attribution.ownersAfterPoolReturn.insert(payload.sequence);
                    }
                    if (IsWriteAccess(event.access)) ++pbufferWrites;
                }
            }
        }
        for (auto const& op : operations) if (op.hasCompleteInterval) ++payloadOperationsPaired;
        pbufferOutput.close();

        const auto eventAttributionPath = std::filesystem::path(outputPath).parent_path() / "pbuffer-event-attribution.csv";
        std::ofstream eventAttributionOutput(eventAttributionPath, std::ios::out | std::ios::trunc);
        if (!eventAttributionOutput) throw std::runtime_error("Cannot create pBuffer event attribution CSV.");
        eventAttributionOutput << "access_sequence,access_step,address,size,access,pc,module,instruction_bytes,thread_id,active_api_call_sequences,owners_before_managed_return,owners_before_release,owners_after_release,owners_after_gc,owners_after_completion_exit,owners_after_pool_return,cross_operation_reuse\n";
        size_t crossOperationReuseReads = 0;
        size_t uniquePhysicalReads = 0;
        size_t uniquePhysicalReadsAfterRelease = 0;
        size_t uniquePhysicalReadsAfterPoolReturn = 0;
        for (auto const& [key, attribution] : eventAttributions)
        {
            const auto [accessSequence, accessStep, address, size, accessKind, threadId, pc] = key;
            const bool isRead = accessKind == static_cast<int>(DataAccessType::Read);
            const bool crossReuse = !attribution.ownersAfterRelease.empty() &&
                !attribution.ownersBeforeRelease.empty();
            if (isRead) ++uniquePhysicalReads;
            if (isRead && !attribution.ownersAfterRelease.empty()) ++uniquePhysicalReadsAfterRelease;
            if (isRead && !attribution.ownersAfterPoolReturn.empty()) ++uniquePhysicalReadsAfterPoolReturn;
            if (isRead && crossReuse) ++crossOperationReuseReads;

            auto JoinOwners = [](std::set<LONG> const& owners)
            {
                std::ostringstream stream;
                for (auto it = owners.begin(); it != owners.end(); ++it)
                {
                    if (it != owners.begin()) stream << ";";
                    stream << *it;
                }
                return stream.str();
            };

            eventAttributionOutput << accessSequence << "," << accessStep << ","
                << "0x" << std::hex << address << std::dec << "," << size << ","
                << AccessName(static_cast<DataAccessType>(accessKind)) << ","
                << "0x" << std::hex << pc << std::dec << ","
                << attribution.module << ","
                << "\"" << attribution.instructionBytes << "\","
                << threadId << ","
                << "\"" << attribution.activeApiSequences << "\","
                << "\"" << JoinOwners(attribution.ownersBeforeManagedReturn) << "\","
                << "\"" << JoinOwners(attribution.ownersBeforeRelease) << "\","
                << "\"" << JoinOwners(attribution.ownersAfterRelease) << "\","
                << "\"" << JoinOwners(attribution.ownersAfterGc) << "\","
                << "\"" << JoinOwners(attribution.ownersAfterCompletionExit) << "\","
                << "\"" << JoinOwners(attribution.ownersAfterPoolReturn) << "\","
                << (crossReuse ? "true" : "false") << "\n";
        }
        eventAttributionOutput.close();

        const auto callerOutputPath = std::filesystem::path(outputPath).parent_path() / "pbuffer-callers.csv";
        std::ofstream callerOutput(callerOutputPath, std::ios::out | std::ios::trunc);
        if (!callerOutput) throw std::runtime_error("Cannot create pBuffer caller output CSV.");
        callerOutput << "access_sequence,access_step,address,size,pc,module,instruction_bytes,thread_id,first_return_address,first_return_module,rbp_frame_chain,owners_after_release,owners_after_gc,owners_after_completion_exit,owners_after_pool_return\n";
        for (auto const& [key, attribution] : eventAttributions)
        {
            const auto [accessSequence, accessStep, address, size, accessKind, threadId, pc] = key;
            if (accessKind != static_cast<int>(DataAccessType::Read) || attribution.ownersAfterRelease.empty()) continue;
            auto JoinOwners = [](std::set<LONG> const& owners)
            {
                std::ostringstream stream;
                for (auto it = owners.begin(); it != owners.end(); ++it)
                {
                    if (it != owners.begin()) stream << ";";
                    stream << *it;
                }
                return stream.str();
            };
            callerOutput << accessSequence << "," << accessStep << ","
                << "0x" << std::hex << address << std::dec << "," << size << ","
                << "0x" << std::hex << pc << std::dec << ","
                << attribution.module << ","
                << "\"" << attribution.instructionBytes << "\","
                << threadId << ","
                << "0x" << std::hex << attribution.callerReturnAddress << std::dec << ","
                << attribution.callerModule << ","
                << "\"" << attribution.frameChain << "\","
                << "\"" << JoinOwners(attribution.ownersAfterRelease) << "\","
                << "\"" << JoinOwners(attribution.ownersAfterGc) << "\","
                << "\"" << JoinOwners(attribution.ownersAfterCompletionExit) << "\","
                << "\"" << JoinOwners(attribution.ownersAfterPoolReturn) << "\"\n";
        }
        callerOutput.close();

        std::cout << "TTD_PBUFFER_CALLERS=" << callerOutputPath.string() << "\n";
        std::cout << "TTD_PBUFFER_COMPLETE"
                  << " ranges=" << payloadRanges.size()
                  << " pairedOperations=" << payloadOperationsPaired
                  << " accesses=" << pbufferAccesses
                  << " reads=" << pbufferReads
                  << " writes=" << pbufferWrites
                  << " nativeReadsAfterReleaseRows=" << nativeReadsAfterReleaseRows
                  << " nativeReadsAfterReleaseUnique=" << uniqueNativeReadsAfterRelease.size()
                  << " nativeReadsAfterGcRows=" << nativeReadsAfterGcRows
                  << " nativeReadsAfterGcUnique=" << uniqueNativeReadsAfterGc.size()
                  << " nativeReadsAfterPoolReturnRows=" << nativeReadsAfterPoolReturnRows
                  << " nativeReadsAfterPoolReturnUnique=" << uniqueNativeReadsAfterPoolReturn.size()
                  << " unmappedReadsAfterReleaseUnique=" << uniqueUnmappedReadsAfterRelease.size()
                  << " unmappedReadsAfterPoolReturnUnique=" << uniqueUnmappedReadsAfterPoolReturn.size()
                  << " uniquePhysicalReadsAfterPoolReturn=" << uniquePhysicalReadsAfterPoolReturn
                  << " crossOperationReuseReads=" << crossOperationReuseReads
                  << " uniquePhysicalReads=" << uniquePhysicalReads
                  << " uniquePhysicalReadsAfterRelease=" << uniquePhysicalReadsAfterRelease
                  << " output=" << pbufferOutputPath.string()
                  << " eventAttribution=" << eventAttributionPath.string() << "\n";

        std::cout << "TTD_REPLAY_COMPLETE"
                  << " markerPairs=" << completePairs
                  << " apiCallPairs=" << apiCallPairs
                  << " apiCallRecords=" << apiCalls.size()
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
