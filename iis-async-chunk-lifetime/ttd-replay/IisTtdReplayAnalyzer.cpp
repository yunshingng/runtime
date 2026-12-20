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
        std::regex operationTypeExpression(R"(operationType=([^ ]+))");
        std::smatch operationTypeMatch;
        if (std::regex_search(line, operationTypeMatch, operationTypeExpression))
        {
            op.operationType = operationTypeMatch[1].str();
        }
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
    if (argc != 4 && argc != 12)
    {
        std::cerr << "Usage: IisTtdReplayAnalyzer <trace.run> <native-pending.log> <output.csv> [returnSeq returnStep postGcSeq postGcStep completionEntrySeq completionEntryStep completionExitSeq completionExitStep]\n";
        return 2;
    }

    const std::string tracePath = argv[1];
    const std::string nativeLogPath = argv[2];
    const std::string outputPath = argv[3];
    const bool useKnownPositions = argc == 12;

    try
    {
        auto operations = LoadPending(nativeLogPath);
        if (useKnownPositions)
        {
            if (operations.size() != 1)
            {
                throw std::runtime_error("Known-position replay requires exactly one PENDING record.");
            }
            auto makePosition = [&](int sequenceArg, int stepArg)
            {
                return Position{
                    SequenceId{std::stoull(argv[sequenceArg])},
                    StepCount{std::stoull(argv[stepArg])}
                };
            };
            auto& op = operations.front();
            op.returnPosition = makePosition(4, 5);
            op.postGcPosition = makePosition(6, 7);
            op.completionEntryPosition = makePosition(8, 9);
            op.completionExitPosition = makePosition(10, 11);
            if (!(op.returnPosition < op.postGcPosition &&
                  op.postGcPosition < op.completionEntryPosition &&
                  op.completionEntryPosition < op.completionExitPosition))
            {
                throw std::runtime_error("Known marker positions are not strictly ordered.");
            }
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
        for (auto const& op : operations)
        {
            descriptorRanges.emplace(op.descriptors, op.descriptors + op.descriptorBytes);
            if (!useKnownPositions)
            {
                returnMarkers.insert(op.returnMarker);
                postGcMarkers.insert(op.postGcMarker);
                completionEntryMarkers.insert(op.completionEntryMarker);
                completionExitMarkers.insert(op.completionExitMarker);
            }
        }

        for (auto const& range : descriptorRanges)
        {
            cursor->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{range.first},
                .Size = range.second - range.first,
                .AccessMask = DataAccessMask::ReadWrite | DataAccessMask::Overwrite
            });
        }
        if (!useKnownPositions)
        {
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
        }

        ReplayContext context;
        cursor->SetMemoryWatchpointCallback(MemoryWatchpointCallback, reinterpret_cast<uintptr_t>(&context));
        cursor->SetEventMask(EventMask::MemoryWatchpoint);
        // Keep sequential ordering, but let TTD filter out segments that cannot access the watched descriptor/marker ranges.
        cursor->SetReplayFlags(ReplayFlags::ReplaySegmentsSequentially);
        const Position replayStart = useKnownPositions ? operations.front().returnPosition : Position::Min;
        const Position replayEnd = useKnownPositions ? operations.front().completionExitPosition : Position::Max;
        cursor->SetPosition(replayStart);

        std::cout << "TTD_REPLAY_BEGIN operations=" << operations.size()
                  << " watchRanges=" << descriptorRanges.size()
                  << " markers=" << (returnMarkers.size() + postGcMarkers.size() + completionEntryMarkers.size() + completionExitMarkers.size())
                  << " bounded=" << useKnownPositions << "\n";

        auto const replayResult = useKnownPositions
            ? cursor->ReplayForward(replayEnd)
            : cursor->ReplayForward();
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
        output << "sequence,operation_type,branch,chunks,return_sequence,return_step,post_gc_sequence,post_gc_step,completion_entry_sequence,completion_entry_step,completion_exit_sequence,completion_exit_step,access_sequence,access_step,address,size,access,phase,pc,instruction_bytes,stack_pointer,frame_pointer,stack_snapshot,thread_id,module,rdi,rcx,rdi_plus_rcx,rax,rdx,rsi,r8,r9,rsp,rbp,descriptor_slot_index,descriptor_slot_start,descriptor_bytes_at_return,descriptor_bytes_at_post_gc,descriptor_bytes_at_access\n";
        UniqueCursor pcCursor{ engine->NewCursor() };
        if (!pcCursor) throw std::runtime_error("Failed to create TTD cursor for instruction attribution.");

        for (auto& op : operations)
        {
            if (useKnownPositions)
            {
                ++completePairs;
            }
            else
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
            }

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
                uint64_t stackPointer = 0;
                uint64_t framePointer = 0;
                uint64_t rdi = 0, rcx = 0, rdiPlusRcx = 0;
                uint64_t rax = 0, rdx = 0, rsi = 0, r8 = 0, r9 = 0;
                uint64_t rsp = 0, rbp = 0;
                uint64_t descriptorSlotIndex = UINT64_MAX;
                uint64_t descriptorSlotStart = 0;
                std::string descriptorBytesAtReturn;
                std::string descriptorBytesAtPostGc;
                std::string descriptorBytesAtAccess;
                if (event.access == DataAccessType::Read &&
                    (narrowModule.find("ntdll") != std::string::npos ||
                     narrowModule.find("kernelbase") != std::string::npos ||
                     narrowModule.find("kernel32") != std::string::npos ||
                     narrowModule.find("aspnetcorev2") != std::string::npos ||
                     narrowModule.find("iiscore") != std::string::npos ||
                     narrowModule.find("w3core") != std::string::npos))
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

                    // Capture the real x64 operand registers at each native read.
                    // This is essential for distinguishing a descriptor dereference
                    // (e.g. [rdi+rcx]) from an unrelated stack-frame reuse at the same address.
                    if (narrowModule.find("iiscore") != std::string::npos ||
                        narrowModule.find("aspnetcorev2_inprocess") != std::string::npos)
                    {
                        RegisterContext registerBuffer = pcCursor->GetCrossPlatformContext();
                        auto const* amd64 = reinterpret_cast<AMD64_CONTEXT const*>(&registerBuffer);
                        rdi = amd64->Rdi;
                        rcx = amd64->Rcx;
                        rdiPlusRcx = rdi + rcx;
                        rax = amd64->Rax;
                        rdx = amd64->Rdx;
                        rsi = amd64->Rsi;
                        r8 = amd64->R8;
                        r9 = amd64->R9;
                        rsp = amd64->Rsp;
                        rbp = amd64->Rbp;

                        const uint64_t elementSize = op.chunkCount == 0 ? 0 : op.descriptorBytes / op.chunkCount;
                        if (elementSize != 0 && event.address >= op.descriptors &&
                            event.address < op.descriptors + op.descriptorBytes)
                        {
                            descriptorSlotIndex = (event.address - op.descriptors) / elementSize;
                            descriptorSlotStart = op.descriptors + descriptorSlotIndex * elementSize;

                            auto readHexAt = [&](Position const& position, uint64_t address, size_t byteCount)
                            {
                                pcCursor->SetPosition(position);
                                std::vector<uint8_t> bytes(byteCount);
                                auto memoryResult = pcCursor->QueryMemoryBuffer(
                                    GuestAddress{address}, BufferView{bytes.data(), bytes.size()});
                                const size_t valid = std::min(bytes.size(), memoryResult.Memory.Size);
                                std::ostringstream stream;
                                stream << std::hex << std::setfill('0');
                                for (size_t i = 0; i < valid; ++i)
                                {
                                    if (i) stream << " ";
                                    stream << std::setw(2) << static_cast<unsigned>(bytes[i]);
                                }
                                return stream.str();
                            };

                            descriptorBytesAtReturn = readHexAt(op.returnPosition, descriptorSlotStart, static_cast<size_t>(elementSize));
                            descriptorBytesAtPostGc = readHexAt(op.postGcPosition, descriptorSlotStart, static_cast<size_t>(elementSize));
                            descriptorBytesAtAccess = readHexAt(event.position, descriptorSlotStart, static_cast<size_t>(elementSize));
                            (void)pcCursor->SetPosition(event.position);
                        }
                    }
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
                       << "0x" << std::hex << rdi << ","
                       << "0x" << rcx << ","
                       << "0x" << rdiPlusRcx << ","
                       << "0x" << rax << ","
                       << "0x" << rdx << ","
                       << "0x" << rsi << ","
                       << "0x" << r8 << ","
                       << "0x" << r9 << ","
                       << "0x" << rsp << ","
                       << "0x" << rbp << std::dec << ","
                       << (descriptorSlotIndex == UINT64_MAX ? std::string{} : std::to_string(descriptorSlotIndex)) << ","
                       << (descriptorSlotStart == 0 ? std::string{} : ("0x" + [&] { std::ostringstream v; v << std::hex << descriptorSlotStart; return v.str(); }())) << ","
                       << "\"" << descriptorBytesAtReturn << "\","
                       << "\"" << descriptorBytesAtPostGc << "\","
                       << "\"" << descriptorBytesAtAccess << "\"\n";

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
