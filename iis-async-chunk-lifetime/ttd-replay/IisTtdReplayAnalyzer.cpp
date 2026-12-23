// TTD Replay API analyzer for IIS HTTP_DATA_CHUNK lifetime.
#include <assert.h>
#define DBG_ASSERT(cond) assert(cond)
#include <Formatters.h>
#include <TTD/IReplayEngineStl.h>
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
    std::string operationType = "unknown";
    uint64_t handler = 0;
    uint64_t descriptors = 0;
    uint64_t descriptorBytes = 0;
    uint64_t descriptorSize = 0;
    uint64_t chunkCount = 0;
    uint64_t expectedPBuffer = 0;
    uint64_t expectedPBufferBytes = 0;
    bool pBufferSubstitutionApplied = false;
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

struct DestinationCandidate
{
    LONG sequence = 0;
    uint64_t destination = 0;
    uint64_t source = 0;
    uint64_t expectedPBuffer = 0;
    Position sourcePosition = Position::Invalid;
    Position completionExitPosition = Position::Invalid;
    uint32_t threadId = 0;
};

struct PayloadCandidate
{
    LONG sequence = 0;
    uint64_t descriptor = 0;
    uint64_t source = 0;
    uint64_t buffer = 0;
    uint64_t length = 0;
    uint64_t expectedPBuffer = 0;
    Position sourcePosition = Position::Invalid;
    Position completionExitPosition = Position::Invalid;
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
        std::regex operationTypeExpression(R"(operationType=([^ ]+))");
        std::smatch operationTypeMatch;
        if (std::regex_search(line, operationTypeMatch, operationTypeExpression))
        {
            op.operationType = operationTypeMatch[1].str();
        }
        op.chunkCount = chunks;
        op.descriptorSize = elementSize;
        (void)TryGetHex(line, "expectedPBuffer", op.expectedPBuffer);
        (void)TryGetDecimal(line, "expectedPBufferBytes", op.expectedPBufferBytes);
        op.pBufferSubstitutionApplied = line.find("pBufferSubstitutionApplied=true") != std::string::npos;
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

static std::vector<std::string> ParseCsvFields(std::string const& line)
{
    std::vector<std::string> fields;
    std::string field;
    bool quoted = false;
    for (size_t i = 0; i < line.size(); ++i)
    {
        const char ch = line[i];
        if (ch == '"')
        {
            if (quoted && i + 1 < line.size() && line[i + 1] == '"')
            {
                field.push_back('"');
                ++i;
            }
            else
            {
                quoted = !quoted;
            }
        }
        else if (ch == ',' && !quoted)
        {
            fields.push_back(std::move(field));
            field.clear();
        }
        else
        {
            field.push_back(ch);
        }
    }
    fields.push_back(std::move(field));
    return fields;
}

static bool ParseHexBytes(std::string const& text, std::vector<uint8_t>& bytes)
{
    bytes.clear();
    int high = -1;
    for (unsigned char ch : text)
    {
        if (std::isspace(ch)) continue;
        int value = -1;
        if (ch >= '0' && ch <= '9') value = ch - '0';
        else if (ch >= 'a' && ch <= 'f') value = ch - 'a' + 10;
        else if (ch >= 'A' && ch <= 'F') value = ch - 'A' + 10;
        else return false;
        if (high < 0) high = value;
        else
        {
            bytes.push_back(static_cast<uint8_t>((high << 4) | value));
            high = -1;
        }
    }
    return high < 0;
}

static uint64_t ReadU64(std::vector<uint8_t> const& bytes, size_t offset)
{
    if (offset > bytes.size() || bytes.size() - offset < sizeof(uint64_t))
        throw std::runtime_error("Register context is shorter than the AMD64 register offset.");
    uint64_t value = 0;
    std::memcpy(&value, bytes.data() + offset, sizeof(value));
    return value;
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
        const bool hasSubstitutionRecords = std::any_of(operations.begin(), operations.end(),
            [](PendingOperation const& op) { return op.expectedPBuffer != 0; });
        if (hasSubstitutionRecords)
        {
            operations.erase(std::remove_if(operations.begin(), operations.end(),
                [](PendingOperation const& op) { return op.expectedPBuffer == 0 || !op.pBufferSubstitutionApplied; }),
                operations.end());
            if (operations.empty())
                throw std::runtime_error("Substitution trace has no pending sequence with an applied unique pBuffer replacement.");
            std::cout << "TTD_SUBSTITUTION_ONLY_OPERATIONS=" << operations.size() << "\\n";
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
        std::set<std::pair<uint64_t, uint64_t>> payloadRanges;
        std::set<uint64_t> returnMarkers;
        std::set<uint64_t> postGcMarkers;
        std::set<uint64_t> completionEntryMarkers;
        std::set<uint64_t> completionExitMarkers;
        for (auto const& op : operations)
        {
            descriptorRanges.emplace(op.descriptors, op.descriptors + op.descriptorBytes);
            if (op.expectedPBuffer != 0 && op.pBufferSubstitutionApplied && op.expectedPBufferBytes != 0 &&
                op.expectedPBuffer <= UINT64_MAX - op.expectedPBufferBytes)
            {
                payloadRanges.emplace(op.expectedPBuffer, op.expectedPBuffer + op.expectedPBufferBytes);
            }
            returnMarkers.insert(op.returnMarker);
            postGcMarkers.insert(op.postGcMarker);
            completionEntryMarkers.insert(op.completionEntryMarker);
            completionExitMarkers.insert(op.completionExitMarker);
        }

        for (auto const& range : descriptorRanges)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{range.first},
                .Size = range.second - range.first,
                .AccessMask = DataAccessMask::ReadWrite | DataAccessMask::Overwrite
            });
        }
        // Watch each unique, pinned replacement payload directly. This proves
        // whether any consumer actually dereferences the post-return pBuffer,
        // without relying on broad stack-slot address windows or MOVUPS heuristics.
        for (auto const& range : payloadRanges)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{range.first},
                .Size = range.second - range.first,
                .AccessMask = DataAccessMask::Read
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

        ReplayContext context;
        std::vector<DestinationCandidate> destinationCandidates;
        size_t simdMovupsReadEvents = 0;
        size_t simdMovupsRegisterMatches = 0;
        size_t simdDestinationCandidates = 0;
        cursor->SetMemoryWatchpointCallback(MemoryWatchpointCallback, reinterpret_cast<uintptr_t>(&context));
        cursor->SetEventMask(EventMask::MemoryWatchpoint);
        // Keep sequential ordering, but let TTD filter out segments that cannot access the watched descriptor/marker ranges.
        cursor->SetReplayFlags(ReplayFlags::ReplaySegmentsSequentially);
        cursor->SetPosition(Position::Min);

        std::cout << "TTD_REPLAY_BEGIN operations=" << operations.size()
                  << " watchRanges=" << descriptorRanges.size()
                  << " payloadWatchRanges=" << payloadRanges.size()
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
        output << "sequence,operation_type,branch,chunks,return_sequence,return_step,post_gc_sequence,post_gc_step,completion_entry_sequence,completion_entry_step,completion_exit_sequence,completion_exit_step,access_sequence,access_step,address,size,access,phase,pc,instruction_bytes,stack_pointer,frame_pointer,stack_snapshot,thread_id,module,register_context_hex,memory_bytes_at_event,memory_bytes_size\n";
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
                // Capture instruction bytes and the current native stack around a
                // candidate read. This lets us distinguish a native caller from later
                // stack-address reuse by unrelated diagnostic/runtime frames.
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

                std::string instructionBytes;
                std::string stackSnapshot;
                std::string registerContextHex;
                std::string memoryBytesAtEvent;
                size_t memoryBytesSize = 0;
                uint64_t stackPointer = 0;
                uint64_t framePointer = 0;
                if ((event.access == DataAccessType::Read || IsWriteAccess(event.access)) &&
                    (narrowModule.find("ntdll") != std::string::npos ||
                     narrowModule.find("kernelbase") != std::string::npos ||
                     narrowModule.find("kernel32") != std::string::npos ||
                     narrowModule.find("aspnetcorev2") != std::string::npos ||
                     narrowModule.find("iiscore") != std::string::npos ||
                     narrowModule.find("w3core") != std::string::npos ||
                     narrowModule.find("coreclr") != std::string::npos ||
                     narrowModule.find("system.private.corelib") != std::string::npos ||
                     narrowModule == "<unmapped>"))
                {
                    uint8_t code[16]{};
                    auto codeResult = pcCursor->QueryMemoryBuffer(GuestAddress{pc}, BufferView{code, sizeof(code)});
                    (void)codeResult;
                    std::ostringstream codeStream;
                    codeStream << std::hex << std::setfill('0');
                    for (size_t i = 0; i < sizeof(code); ++i)
                    {
                        if (i) codeStream << " ";
                        codeStream << std::setw(2) << static_cast<unsigned>(code[i]);
                    }
                    instructionBytes = codeStream.str();

                    stackPointer = static_cast<uint64_t>(pcCursor->GetStackPointer());
                    framePointer = static_cast<uint64_t>(pcCursor->GetFramePointer());
                    if (stackPointer != 0)
                    {
                        uint8_t stack[64]{};
                        auto stackResult = pcCursor->QueryMemoryBuffer(GuestAddress{stackPointer}, BufferView{stack, sizeof(stack)});
                        (void)stackResult;
                        std::ostringstream stackStream;
                        stackStream << std::hex << std::setfill('0');
                        for (size_t i = 0; i < sizeof(stack); ++i)
                        {
                            if (i) stackStream << " ";
                            stackStream << std::setw(2) << static_cast<unsigned>(stack[i]);
                        }
                        stackSnapshot = stackStream.str();
                    }

                    // Capture raw x64 register context for IISCore accesses so
                    // register-relative write destinations can be reconstructed.
                    const bool pBufferFieldRead = event.access == DataAccessType::Read &&
                        event.address >= op.descriptors && event.address < op.descriptors + op.descriptorBytes &&
                        ((event.address - op.descriptors) % op.descriptorSize) == 8;
                    if (narrowModule.find("iiscore") != std::string::npos || pBufferFieldRead ||
                        (narrowModule == "<unmapped>" && instructionBytes.rfind("0f 10 07", 0) == 0))
                    {
                        auto registerContext = pcCursor->GetCrossPlatformContext();
                        auto const* contextBytes = reinterpret_cast<uint8_t const*>(&registerContext);
                        std::ostringstream contextStream;
                        contextStream << std::hex << std::setfill('0');
                        for (size_t i = 0; i < sizeof(registerContext); ++i)
                        {
                            if (i) contextStream << " ";
                            contextStream << std::setw(2) << static_cast<unsigned>(contextBytes[i]);
                        }
                        registerContextHex = contextStream.str();

                        // IISCore's SIMD descriptor-copy sequence starts with
                        // movups xmm0, [rdi], then writes 32 bytes to
                        // [rax + (r14 << 5)]. Capture that destination so a
                        // second replay can watch the actual copied object.
                        // Match the source load by the decoded instruction bytes.
                        // Do not gate on sizeof(CROSS_PLATFORM_CONTEXT): the API returns
                        // the x64 context in a cross-platform wrapper whose native size
                        // is not the AMD64_CONTEXT size. The register offsets below are
                        // the documented AMD64_CONTEXT offsets for this x64 worker.
                        if (instructionBytes.rfind("0f 10 07", 0) == 0)
                        {
                            ++simdMovupsReadEvents;
                            uint64_t rax = 0;
                            uint64_t rdi = 0;
                            uint64_t r14 = 0;
                            std::memcpy(&rax, contextBytes + 0x78, sizeof(rax));
                            std::memcpy(&rdi, contextBytes + 0xb0, sizeof(rdi));
                            std::memcpy(&r14, contextBytes + 0xe8, sizeof(r14));
                            const bool sourceMatches = (rdi == event.address);
                            if (sourceMatches) ++simdMovupsRegisterMatches;
                            if (event.access == DataAccessType::Read &&
                                sourceMatches &&
                                rax != 0 &&
                                r14 <= (UINT64_MAX >> 5))
                            {
                                // Decode pBuffer from the exact descriptor prefix
                                // consumed by this IISCore MOVUPS instruction. In the
                                // substitution experiment, accept only the pointer unique
                                // to this operation's sequence.
                                uint8_t descriptorHead[16]{};
                                auto descriptorHeadResult = pcCursor->QueryMemoryBuffer(
                                    GuestAddress{rdi}, BufferView{descriptorHead, sizeof(descriptorHead)});
                                uint64_t observedPBuffer = 0;
                                if (descriptorHeadResult.Memory.Size >= sizeof(descriptorHead))
                                {
                                    std::memcpy(&observedPBuffer, descriptorHead + 8, sizeof(observedPBuffer));
                                }
                                const bool expectedPointerMatches =
                                    op.expectedPBuffer == 0 || observedPBuffer == op.expectedPBuffer;
                                if (expectedPointerMatches)
                                {
                                    const uint64_t destination = rax + (r14 << 5);
                                    if (destination <= UINT64_MAX - 32)
                                    {
                                        destinationCandidates.push_back(DestinationCandidate{
                                            op.sequence,
                                            destination,
                                            rdi,
                                            op.expectedPBuffer,
                                            event.position,
                                            op.completionExitPosition,
                                            event.threadId
                                        });
                                        ++simdDestinationCandidates;
                                    }
                                }
                            }
                        }

                        // Overwrite events are recorded before the instruction;
                        // Write events provide the corresponding write observation.
                        // Query the target bytes at the event position for both.
                        uint8_t memoryBytes[64]{};
                        const size_t requested = static_cast<size_t>(
                            std::min<uint64_t>(event.size, sizeof(memoryBytes)));
                        if (requested > 0)
                        {
                            auto memoryResult = pcCursor->QueryMemoryBuffer(
                                GuestAddress{event.address}, BufferView{memoryBytes, requested});
                            memoryBytesSize = std::min<size_t>(requested, memoryResult.Memory.Size);
                            std::ostringstream memoryStream;
                            memoryStream << std::hex << std::setfill('0');
                            for (size_t i = 0; i < memoryBytesSize; ++i)
                            {
                                if (i) memoryStream << " ";
                                memoryStream << std::setw(2) << static_cast<unsigned>(memoryBytes[i]);
                            }
                            memoryBytesAtEvent = memoryStream.str();
                        }
                    }
                }

                const char* phase = event.position < op.postGcPosition
                    ? "AFTER_RETURN_BEFORE_POST_GC"
                    : (event.position < op.completionEntryPosition
                        ? "AFTER_POST_GC_BEFORE_CALLBACK"
                        : "IN_CALLBACK");
                output << op.sequence << ","
                       << op.operationType << ","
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
                       << "0x" << std::hex << stackPointer << std::dec << ","
                       << "0x" << std::hex << framePointer << std::dec << ","
                       << "\"" << stackSnapshot << "\","
                       << event.threadId << "," << narrowModule << ","
                       << "\"" << registerContextHex << "\","
                       << "\"" << memoryBytesAtEvent << "\","
                       << memoryBytesSize << "\n";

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

        // Direct payload watches are independent of descriptor-copy candidate
        // detection. A native read from this unique pinned Z-buffer after return
        // proves that a consumer dereferenced the substituted pBuffer.
        const auto directPayloadOutputPath =
            std::filesystem::path(outputPath).parent_path() / "direct-payload-accesses.csv";
        std::ofstream directPayloadOutput(directPayloadOutputPath, std::ios::out | std::ios::trunc);
        if (!directPayloadOutput) throw std::runtime_error("Cannot create direct payload access CSV.");
        directPayloadOutput << "sequence,expected_pBuffer,payload_offset,access_sequence,access_step,address,size,access,phase,pc,module,thread_id,instruction_bytes\n";
        size_t directPayloadAccessRows = 0;
        size_t directPayloadReadRows = 0;
        for (auto const& op : operations)
        {
            if (op.expectedPBuffer == 0 || !op.pBufferSubstitutionApplied ||
                op.expectedPBufferBytes == 0 || op.expectedPBuffer > UINT64_MAX - op.expectedPBufferBytes ||
                op.returnPosition == Position::Invalid || op.completionExitPosition == Position::Invalid)
            {
                continue;
            }

            const uint64_t payloadEnd = op.expectedPBuffer + op.expectedPBufferBytes;
            for (auto const& event : context.events)
            {
                if (event.position <= op.returnPosition || event.position >= op.completionExitPosition ||
                    !InRange(event.address, event.size, op.expectedPBuffer, payloadEnd) ||
                    (event.access != DataAccessType::Read && !IsWriteAccess(event.access)))
                {
                    continue;
                }

                pcCursor->SetPosition(event.position);
                const uint64_t pc = static_cast<uint64_t>(pcCursor->GetProgramCounter());
                const auto module = ModuleForPc(*engine, pc, event.position);
                std::string narrowModule;
                for (wchar_t ch : module)
                {
                    narrowModule.push_back((ch >= 0 && ch <= 0x7f) ? static_cast<char>(ch) : '?');
                }
                std::transform(narrowModule.begin(), narrowModule.end(), narrowModule.begin(),
                    [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });

                uint8_t code[16]{};
                (void)pcCursor->QueryMemoryBuffer(GuestAddress{pc}, BufferView{code, sizeof(code)});
                std::ostringstream codeStream;
                codeStream << std::hex << std::setfill('0');
                for (size_t i = 0; i < sizeof(code); ++i)
                {
                    if (i) codeStream << " ";
                    codeStream << std::setw(2) << static_cast<unsigned>(code[i]);
                }

                const char* phase = event.position < op.postGcPosition
                    ? "AFTER_RETURN_BEFORE_POST_GC"
                    : (event.position < op.completionEntryPosition
                        ? "AFTER_POST_GC_BEFORE_CALLBACK"
                        : "IN_CALLBACK_BEFORE_EXIT");

                directPayloadOutput << op.sequence << ","
                    << "0x" << std::hex << op.expectedPBuffer << std::dec << ","
                    << "0x" << std::hex << (event.address - op.expectedPBuffer) << std::dec << ","
                    << static_cast<uint64_t>(event.position.Sequence) << ","
                    << static_cast<uint64_t>(event.position.Steps) << ","
                    << "0x" << std::hex << event.address << std::dec << ","
                    << event.size << ","
                    << AccessName(event.access) << ","
                    << phase << ","
                    << "0x" << std::hex << pc << std::dec << ","
                    << narrowModule << ","
                    << event.threadId << ","
                    << codeStream.str() << "\n";
                ++directPayloadAccessRows;
                if (event.access == DataAccessType::Read) ++directPayloadReadRows;
            }
        }
        directPayloadOutput.close();

        std::cout << "TTD_DIRECT_PAYLOAD_ACCESS_REPLAY_COMPLETE"
                  << " payloadWatchRanges=" << payloadRanges.size()
                  << " accessRows=" << directPayloadAccessRows
                  << " reads=" << directPayloadReadRows
                  << " output=" << directPayloadOutputPath.string() << "\n";

        // Fallback candidate extraction from the CSV just written. This is
        // intentionally independent of the in-callback candidate path above:
        // the CSV is the durable record containing the exact PC, source address,
        // instruction bytes, and raw AMD64_CONTEXT snapshot for each access.
        size_t csvFallbackRows = 0;
        size_t csvFallbackMatches = 0;
        if (destinationCandidates.empty())
        {
            std::ifstream csvInput(outputPath);
            if (!csvInput) throw std::runtime_error("Cannot reopen descriptor CSV for destination candidate fallback.");
            std::string line;
            (void)std::getline(csvInput, line); // header
            while (std::getline(csvInput, line))
            {
                auto fields = ParseCsvFields(line);
                if (fields.size() < 26) continue;
                if (fields[16] != "READ" ||
                    fields[19].rfind("0f 10 07", 0) != 0 ||
                    fields[24].find("iiscore") == std::string::npos)
                {
                    continue;
                }
                ++csvFallbackRows;

                uint64_t sequence = 0;
                uint64_t sourceAddress = 0;
                uint64_t accessSequence = 0;
                uint64_t accessStep = 0;
                uint64_t threadId = 0;
                try
                {
                    sequence = std::stoull(fields[0], nullptr, 10);
                    sourceAddress = std::stoull(fields[14], nullptr, 0);
                    accessSequence = std::stoull(fields[12], nullptr, 10);
                    accessStep = std::stoull(fields[13], nullptr, 10);
                    threadId = std::stoull(fields[23], nullptr, 10);
                }
                catch (...)
                {
                    continue;
                }

                std::vector<uint8_t> contextBytes;
                if (!ParseHexBytes(fields[25], contextBytes) || contextBytes.size() < 0xf0)
                    continue;

                const uint64_t rax = ReadU64(contextBytes, 0x78);
                const uint64_t rdi = ReadU64(contextBytes, 0xb0);
                const uint64_t r14 = ReadU64(contextBytes, 0xe8);
                if (rdi != sourceAddress || rax == 0 || r14 > (UINT64_MAX >> 5))
                    continue;

                auto operation = std::find_if(operations.begin(), operations.end(),
                    [sequence](PendingOperation const& candidate) { return candidate.sequence == static_cast<LONG>(sequence); });
                if (operation == operations.end()) continue;
                if (operation->expectedPBuffer != 0)
                {
                    std::vector<uint8_t> descriptorHead;
                    if (!ParseHexBytes(fields[26], descriptorHead) || descriptorHead.size() < 16 ||
                        ReadU64(descriptorHead, 8) != operation->expectedPBuffer) continue;
                }

                const uint64_t destination = rax + (r14 << 5);
                if (destination > UINT64_MAX - 32) continue;

                destinationCandidates.push_back(DestinationCandidate{
                    static_cast<LONG>(sequence),
                    destination,
                    sourceAddress,
                    operation->expectedPBuffer,
                    Position{SequenceId{accessSequence}, StepCount{accessStep}},
                    operation->completionExitPosition,
                    static_cast<uint32_t>(threadId)
                });
                ++csvFallbackMatches;
            }
        }

        std::cout << "TTD_CSV_DESTINATION_FALLBACK"
                  << " scannedInstructionRows=" << csvFallbackRows
                  << " matchedCandidates=" << csvFallbackMatches
                  << " totalCandidates=" << destinationCandidates.size() << "\n";

        // Re-run the trace with watchpoints on the heap/internal objects that
        // IISCore copied the stale stack bytes into. This records the actual
        // destination stores and all later reads of those copied 32-byte slots.
        std::vector<uint64_t> destinationRanges;
        std::vector<PayloadCandidate> payloadCandidates;
        std::set<std::pair<LONG, uint64_t>> payloadKeys;
        for (auto const& candidate : destinationCandidates)
        {
            if (std::find(destinationRanges.begin(), destinationRanges.end(), candidate.destination) == destinationRanges.end())
            {
                destinationRanges.push_back(candidate.destination);
            }
        }

        size_t destinationAccessRows = 0;
        size_t destinationWritesAfterSource = 0;
        size_t destinationReadsAfterWrite = 0;
        std::filesystem::path destinationOutputPath =
            std::filesystem::path(outputPath).parent_path() / "destination-accesses.csv";
        std::ofstream destinationOutput(destinationOutputPath, std::ios::out | std::ios::trunc);
        if (!destinationOutput) throw std::runtime_error("Cannot create destination CSV.");
        destinationOutput << "sequence,source_sequence,source_position,source_address,destination_base,destination_event_sequence,destination_event_step,address,size,access,pc,module,thread_id,instruction_bytes,destination_bytes,destination_bytes_size,rax,r14,rdi\n";

        if (!destinationRanges.empty())
        {
            UniqueCursor destinationCursor{ engine->NewCursor() };
            if (!destinationCursor) throw std::runtime_error("Failed to create TTD cursor for destination watchpoints.");

            for (uint64_t destination : destinationRanges)
            {
                destinationCursor->AddMemoryWatchpoint(MemoryWatchpointData{
                    .Address = GuestAddress{destination},
                    .Size = 32,
                    .AccessMask = DataAccessMask::ReadWrite | DataAccessMask::Overwrite
                });
            }

            ReplayContext destinationContext;
            destinationCursor->SetMemoryWatchpointCallback(
                MemoryWatchpointCallback, reinterpret_cast<uintptr_t>(&destinationContext));
            destinationCursor->SetEventMask(EventMask::MemoryWatchpoint);
            destinationCursor->SetReplayFlags(ReplayFlags::ReplaySegmentsSequentially);
            destinationCursor->SetPosition(Position::Min);
            std::cout << "TTD_DESTINATION_REPLAY_BEGIN candidates=" << destinationCandidates.size()
                      << " uniqueRanges=" << destinationRanges.size() << "\n";
            auto const destinationReplayResult = destinationCursor->ReplayForward();
            if (destinationReplayResult.StopReason == EventType::Error)
            {
                throw std::runtime_error("TTD Replay API reported an error during destination replay.");
            }

            std::sort(destinationContext.events.begin(), destinationContext.events.end(),
                [](MemoryEvent const& a, MemoryEvent const& b)
                {
                    return std::tie(a.position.Sequence, a.position.Steps, a.address, a.size, a.access, a.threadId) <
                           std::tie(b.position.Sequence, b.position.Steps, b.address, b.size, b.access, b.threadId);
                });
            destinationContext.events.erase(
                std::unique(destinationContext.events.begin(), destinationContext.events.end(),
                    [](MemoryEvent const& a, MemoryEvent const& b)
                    {
                        return a.position.Sequence == b.position.Sequence &&
                               a.position.Steps == b.position.Steps &&
                               a.address == b.address &&
                               a.size == b.size &&
                               a.access == b.access &&
                               a.threadId == b.threadId;
                    }),
                destinationContext.events.end());

            for (auto const& candidate : destinationCandidates)
            {
                bool sawWrite = false;
                for (auto const& event : destinationContext.events)
                {
                    // The destination may be consumed on an async completion
                    // worker, so correlate by target address and operation lifetime,
                    // not by the thread that performed the original SIMD copy.
                    if (!(candidate.sourcePosition < event.position) ||
                        !(event.position < candidate.completionExitPosition) ||
                        !InRange(event.address, event.size, candidate.destination, candidate.destination + 32))
                    {
                        continue;
                    }
                    if (event.access != DataAccessType::Read && !IsWriteAccess(event.access)) continue;

                    pcCursor->SetPosition(event.position);
                    const uint64_t pc = static_cast<uint64_t>(pcCursor->GetProgramCounter());
                    const auto module = ModuleForPc(*engine, pc, event.position);
                    const std::wstring moduleName = module;
                    std::string narrowModule;
                    narrowModule.reserve(moduleName.size());
                    for (wchar_t ch : moduleName)
                    {
                        narrowModule.push_back((ch >= 0 && ch <= 0x7f) ? static_cast<char>(ch) : '?');
                    }
                    std::transform(narrowModule.begin(), narrowModule.end(), narrowModule.begin(),
                        [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });

                    uint8_t code[16]{};
                    (void)pcCursor->QueryMemoryBuffer(GuestAddress{pc}, BufferView{code, sizeof(code)});
                    std::ostringstream codeStream;
                    codeStream << std::hex << std::setfill('0');
                    for (size_t i = 0; i < sizeof(code); ++i)
                    {
                        if (i) codeStream << " ";
                        codeStream << std::setw(2) << static_cast<unsigned>(code[i]);
                    }

                    auto registers = pcCursor->GetCrossPlatformContext();
                    auto const* registerBytes = reinterpret_cast<uint8_t const*>(&registers);
                    uint64_t rax = 0, r14 = 0, rdi = 0;
                    std::memcpy(&rax, registerBytes + 0x78, sizeof(rax));
                    std::memcpy(&r14, registerBytes + 0xe8, sizeof(r14));
                    std::memcpy(&rdi, registerBytes + 0xb0, sizeof(rdi));

                    uint8_t destinationBytes[32]{};
                    auto destinationMemory = pcCursor->QueryMemoryBuffer(
                        GuestAddress{candidate.destination},
                        BufferView{destinationBytes, sizeof(destinationBytes)});
                    const size_t destinationBytesSize =
                        std::min<size_t>(sizeof(destinationBytes), destinationMemory.Memory.Size);
                    std::ostringstream destinationStream;
                    destinationStream << std::hex << std::setfill('0');
                    for (size_t i = 0; i < destinationBytesSize; ++i)
                    {
                        if (i) destinationStream << " ";
                        destinationStream << std::setw(2) << static_cast<unsigned>(destinationBytes[i]);
                    }

                    // HTTP_DATA_CHUNK_FROM_MEMORY layout on x64:
                    // DWORD DataChunkType at +0, pBuffer at +8, BufferLength at +16.
                    // Capture the buffer referenced by the stale descriptor so a
                    // third replay can determine whether native code reads/writes
                    // the payload memory named by the copied descriptor.
                    if (event.access == DataAccessType::Read &&
                        destinationBytesSize >= 20)
                    {
                        uint32_t chunkType = UINT32_MAX;
                        uint64_t payloadAddress = 0;
                        uint32_t payloadLength = 0;
                        std::memcpy(&chunkType, destinationBytes + 0, sizeof(chunkType));
                        std::memcpy(&payloadAddress, destinationBytes + 8, sizeof(payloadAddress));
                        std::memcpy(&payloadLength, destinationBytes + 16, sizeof(payloadLength));
                        if (chunkType == 0 &&
                            (candidate.expectedPBuffer == 0 || payloadAddress == candidate.expectedPBuffer) &&
                            payloadAddress >= 0x10000 &&
                            payloadLength > 0 &&
                            payloadLength <= 65536 &&
                            payloadAddress <= UINT64_MAX - payloadLength &&
                            payloadKeys.emplace(candidate.sequence, payloadAddress).second)
                        {
                            payloadCandidates.push_back(PayloadCandidate{
                                candidate.sequence,
                                candidate.destination,
                                candidate.source,
                                payloadAddress,
                                payloadLength,
                                candidate.expectedPBuffer,
                                candidate.sourcePosition,
                                candidate.completionExitPosition
                            });
                        }
                    }

                    destinationOutput << candidate.sequence << ","
                        << candidate.sequence << ","
                        << static_cast<uint64_t>(candidate.sourcePosition.Sequence) << ":"
                        << static_cast<uint64_t>(candidate.sourcePosition.Steps) << ","
                        << "0x" << std::hex << candidate.source << std::dec << ","
                        << "0x" << std::hex << candidate.destination << std::dec << ","
                        << static_cast<uint64_t>(event.position.Sequence) << ","
                        << static_cast<uint64_t>(event.position.Steps) << ","
                        << "0x" << std::hex << event.address << std::dec << ","
                        << event.size << ","
                        << AccessName(event.access) << ","
                        << "0x" << std::hex << pc << std::dec << ","
                        << narrowModule << ","
                        << event.threadId << ","
                        << "\"" << codeStream.str() << "\","
                        << "\"" << destinationStream.str() << "\","
                        << destinationBytesSize << ","
                        << "0x" << std::hex << rax << ","
                        << "0x" << r14 << ","
                        << "0x" << rdi << std::dec << "\n";
                    ++destinationAccessRows;
                    if (IsWriteAccess(event.access))
                    {
                        sawWrite = true;
                        ++destinationWritesAfterSource;
                    }
                    else if (sawWrite)
                    {
                        ++destinationReadsAfterWrite;
                    }
                }
            }
        }
        destinationOutput.close();

        // Third pass: follow pBuffer from each copied HTTP_DATA_CHUNK_FROM_MEMORY.
        // This verifies whether the native consumer actually touches the payload
        // memory selected by the stale descriptor and captures the bytes observed.
        size_t payloadAccessRows = 0;
        size_t payloadReadRows = 0;
        size_t payloadWriteRows = 0;
        const auto payloadOutputPath =
            std::filesystem::path(outputPath).parent_path() / "payload-accesses.csv";
        std::ofstream payloadOutput(payloadOutputPath, std::ios::out | std::ios::trunc);
        if (!payloadOutput) throw std::runtime_error("Cannot create payload access CSV.");
        payloadOutput << "sequence,descriptor,source_address,pBuffer,BufferLength,access_sequence,access_step,address,size,access,pc,module,thread_id,instruction_bytes,payload_bytes,payload_bytes_size\n";

        if (!payloadCandidates.empty())
        {
            UniqueCursor payloadCursor{ engine->NewCursor() };
            if (!payloadCursor) throw std::runtime_error("Failed to create TTD cursor for payload watchpoints.");

            std::set<std::pair<uint64_t, uint64_t>> watchedPayloadRanges;
            for (auto const& candidate : payloadCandidates)
            {
                if (watchedPayloadRanges.emplace(candidate.buffer, candidate.length).second)
                {
                    payloadCursor->AddMemoryWatchpoint(MemoryWatchpointData{
                        .Address = GuestAddress{candidate.buffer},
                        .Size = candidate.length,
                        .AccessMask = DataAccessMask::ReadWrite | DataAccessMask::Overwrite
                    });
                }
            }

            ReplayContext payloadContext;
            payloadCursor->SetMemoryWatchpointCallback(
                MemoryWatchpointCallback, reinterpret_cast<uintptr_t>(&payloadContext));
            payloadCursor->SetEventMask(EventMask::MemoryWatchpoint);
            payloadCursor->SetReplayFlags(ReplayFlags::ReplaySegmentsSequentially);
            payloadCursor->SetPosition(Position::Min);
            std::cout << "TTD_PAYLOAD_REPLAY_BEGIN candidates=" << payloadCandidates.size()
                      << " uniqueRanges=" << watchedPayloadRanges.size() << "\n";
            auto const payloadReplayResult = payloadCursor->ReplayForward();
            if (payloadReplayResult.StopReason == EventType::Error)
            {
                throw std::runtime_error("TTD Replay API reported an error during payload replay.");
            }

            std::sort(payloadContext.events.begin(), payloadContext.events.end(),
                [](MemoryEvent const& a, MemoryEvent const& b)
                {
                    return std::tie(a.position.Sequence, a.position.Steps, a.address, a.size, a.access, a.threadId) <
                           std::tie(b.position.Sequence, b.position.Steps, b.address, b.size, b.access, b.threadId);
                });
            payloadContext.events.erase(
                std::unique(payloadContext.events.begin(), payloadContext.events.end(),
                    [](MemoryEvent const& a, MemoryEvent const& b)
                    {
                        return a.position.Sequence == b.position.Sequence &&
                               a.position.Steps == b.position.Steps &&
                               a.address == b.address &&
                               a.size == b.size &&
                               a.access == b.access &&
                               a.threadId == b.threadId;
                    }),
                payloadContext.events.end());

            for (auto const& candidate : payloadCandidates)
            {
                for (auto const& event : payloadContext.events)
                {
                    if (event.position <= candidate.sourcePosition ||
                        event.position >= candidate.completionExitPosition ||
                        !InRange(event.address, event.size, candidate.buffer, candidate.buffer + candidate.length))
                    {
                        continue;
                    }
                    if (event.access != DataAccessType::Read && !IsWriteAccess(event.access)) continue;

                    pcCursor->SetPosition(event.position);
                    const uint64_t pc = static_cast<uint64_t>(pcCursor->GetProgramCounter());
                    const auto module = ModuleForPc(*engine, pc, event.position);
                    std::string narrowModule;
                    for (wchar_t ch : module)
                    {
                        narrowModule.push_back((ch >= 0 && ch <= 0x7f) ? static_cast<char>(ch) : '?');
                    }
                    std::transform(narrowModule.begin(), narrowModule.end(), narrowModule.begin(),
                        [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });

                    uint8_t code[16]{};
                    (void)pcCursor->QueryMemoryBuffer(GuestAddress{pc}, BufferView{code, sizeof(code)});
                    std::ostringstream codeStream;
                    codeStream << std::hex << std::setfill('0');
                    for (size_t i = 0; i < sizeof(code); ++i)
                    {
                        if (i) codeStream << " ";
                        codeStream << std::setw(2) << static_cast<unsigned>(code[i]);
                    }

                    uint8_t payloadBytes[64]{};
                    const size_t requested = static_cast<size_t>(
                        std::min<uint64_t>(candidate.length, sizeof(payloadBytes)));
                    size_t payloadBytesSize = 0;
                    std::ostringstream payloadStream;
                    payloadStream << std::hex << std::setfill('0');
                    if (requested > 0)
                    {
                        auto payloadMemory = pcCursor->QueryMemoryBuffer(
                            GuestAddress{candidate.buffer}, BufferView{payloadBytes, requested});
                        payloadBytesSize = std::min<size_t>(requested, payloadMemory.Memory.Size);
                        for (size_t i = 0; i < payloadBytesSize; ++i)
                        {
                            if (i) payloadStream << " ";
                            payloadStream << std::setw(2) << static_cast<unsigned>(payloadBytes[i]);
                        }
                    }

                    payloadOutput << candidate.sequence << ","
                                  << "0x" << std::hex << candidate.descriptor << ","
                                  << "0x" << candidate.source << ","
                                  << "0x" << candidate.buffer << std::dec << ","
                                  << candidate.length << ","
                                  << static_cast<uint64_t>(event.position.Sequence) << ","
                                  << static_cast<uint64_t>(event.position.Steps) << ","
                                  << "0x" << std::hex << event.address << std::dec << ","
                                  << event.size << ","
                                  << AccessName(event.access) << ","
                                  << "0x" << std::hex << pc << std::dec << ","
                                  << narrowModule << ","
                                  << event.threadId << ","
                                  << "\"" << codeStream.str() << "\","
                                  << "\"" << payloadStream.str() << "\","
                                  << payloadBytesSize << "\n";
                    ++payloadAccessRows;
                    if (event.access == DataAccessType::Read) ++payloadReadRows;
                    if (IsWriteAccess(event.access)) ++payloadWriteRows;
                }
            }
        }
        payloadOutput.close();

        std::cout << "TTD_PAYLOAD_REPLAY_COMPLETE"
                  << " candidates=" << payloadCandidates.size()
                  << " accessRows=" << payloadAccessRows
                  << " reads=" << payloadReadRows
                  << " writes=" << payloadWriteRows
                  << " output=" << payloadOutputPath.string() << "\n";

        std::cout << "TTD_SIMD_CANDIDATE_CAPTURE"
                  << " movupsReadEvents=" << simdMovupsReadEvents
                  << " registerMatches=" << simdMovupsRegisterMatches
                  << " candidates=" << simdDestinationCandidates << "\n";

        std::cout << "TTD_DESTINATION_REPLAY_COMPLETE"
                  << " candidates=" << destinationCandidates.size()
                  << " uniqueRanges=" << destinationRanges.size()
                  << " destinationAccessRows=" << destinationAccessRows
                  << " destinationWritesAfterSource=" << destinationWritesAfterSource
                  << " destinationReadsAfterWrite=" << destinationReadsAfterWrite
                  << " output=" << destinationOutputPath.string() << "\n";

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
