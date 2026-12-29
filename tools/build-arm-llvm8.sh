#!/usr/bin/env bash
# Rebuild the optional LLVM 8 A32 backend experiment from official archives.
# Inputs are offline. The recipe uses no firmware or device inputs.
set -euo pipefail
export LC_ALL=C SOURCE_DATE_EPOCH=0
if [[ $# != 4 && $# != 5 ]]; then
    echo "usage: bash $0 NEW_DIRECTORY CLANG_LLVM_8_BINARY.tar.xz LLVM_8_SOURCE.tar.xz CFE_8_SOURCE.tar.xz [--phi-pressure|--simple-iv|--asm-inputs|--live-phi|--store-order|--frame-stores|--shared-adds|--join-scheduling|--indexed-loads|--sibling-phi|--group-init|--power-select|--byte-sign|--store-release|--remat-cost|--field-init|--read-test|--call-phi]" >&2
    exit 2
fi
mode=${5:-}
join=no
indexed=no
sibling=no
group=no
power=no
read_test=no
if [[ $mode == --read-test ]]; then
    read_test=yes
    mode=--field-init
fi
fields=no
if [[ $mode == --field-init ]]; then
    fields=yes
    mode=--byte-sign
fi
call_phi=no
if [[ $mode == --call-phi ]]; then
    call_phi=yes
    mode=--store-release
fi
remat=$call_phi
if [[ $mode == --remat-cost ]]; then
    remat=yes
    mode=--byte-sign
fi
release=no
if [[ $mode == --store-release ]]; then
    release=yes
    mode=--power-select
fi
byte=no
if [[ $mode == --byte-sign ]]; then
    byte=yes
    mode=--sibling-phi
fi
if [[ $mode == --power-select ]]; then
    power=yes
    mode=--shared-adds
fi
if [[ $mode == --group-init ]]; then
    group=yes
    mode=--shared-adds
fi
if [[ $mode == --sibling-phi ]]; then
    sibling=yes
    mode=--indexed-loads
fi
recipe=$(dirname "$(realpath "$0")")
if [[ $mode == --indexed-loads ]]; then
    indexed=yes
    mode=--shared-adds
fi
if [[ $mode == --join-scheduling ]]; then
    join=yes
    mode=--shared-adds
fi
case "$mode" in
    "") extra=() ;;
    --phi-pressure) extra=(pressure.o) ;;
    --simple-iv) extra=(pressure.o iv.o) ;;
    --asm-inputs|--live-phi|--store-order|--frame-stores|--shared-adds) extra=(pressure.o iv.o inputs.o) ;;
    *) echo "unknown compiler experiment: $mode" >&2; exit 2 ;;
esac
binary=$(realpath "$2")
llvm=$(realpath "$3")
cfe=$(realpath "$4")
mkdir -- "$1"
cd -- "$1"
export TMPDIR=$PWD
sha256sum --check <<EOF
0f5c314f375ebd5c35b8c1d5e5b161d9efaeff0523bac287f8b4e5b751272f51  $binary
8872be1b12c61450cacc82b3d153eab02be2546ef34fa3580ed14137bb26224c  $llvm
084c115aab0084e63b23eee8c233abb6739c399e29966eaeccfc6e088e0b736b  $cfe
EOF
mkdir prebuilt
tar -xf "$binary" --strip-components=1 -C prebuilt --wildcards \
    '*/include/*' '*/lib/*.a' '*/bin/llvm-config' '*/bin/llvm-tblgen'
tar -xf "$llvm"
tar -xf "$cfe"
mkdir -p lib/clang/8.0.0
cp -a prebuilt/lib/clang/8.0.0/include lib/clang/8.0.0/

arm=llvm-8.0.0.src/lib/Target/ARM
mkdir -p generated driver bin
for spec in 'RegisterInfo register-info' 'InstrInfo instr-info' 'SubtargetInfo subtarget' 'SystemRegister searchable-tables' 'RegisterBank register-bank'; do
  set -- $spec
  prebuilt/bin/llvm-tblgen -I "$arm" -I llvm-8.0.0.src/include -gen-"$2" "$arm/ARM.td" -o generated/ARMGen"$1".inc
done
for file in cfe-8.0.0.src/tools/driver/*.cpp; do
 clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -c "$file" -o driver/"$(basename "$file" .cpp)".o
done

# Use only Clang's original driver and the original prebuilt LLVM libraries,
# except for the A32 frame pass and optional compiler experiments below.
python3 - <<'PY'
from pathlib import Path
src=Path("llvm-8.0.0.src/lib/Target/ARM/ARMFrameLowering.cpp").read_text()
declaration='''
static cl::list<unsigned> CSRPreference("arm-csr-order", cl::CommaSeparated,
    cl::desc("A32 alignment spill preference (r4-r11)"));
'''
code='''        // Prefer an eligible A32 callee-save register for LLVM's existing
        // alignment spill. Keep the normal fallback and original frame size.
        if (!CSRPreference.empty() && !AFI->isThumbFunction() && UnspilledCS1GPRs.front() != ARM::LR) {
          const unsigned GPR[] = {ARM::R4, ARM::R5, ARM::R6, ARM::R7,
                                  ARM::R8, ARM::R9, ARM::R10, ARM::R11};
          for (unsigned N : CSRPreference) {
            if (N < 4 || N > 11)
              report_fatal_error("Invalid A32 preferred register");
            unsigned R = GPR[N-4];
            auto It = llvm::find(UnspilledCS1GPRs, R);
            if (It != UnspilledCS1GPRs.end() && !MRI.isReserved(R) &&
                !MRI.isPhysRegUsed(R)) {
              std::iter_swap(UnspilledCS1GPRs.begin(), It);
              break;
            }
          }
        }
'''
anchor="      if (CS1Spilled && !UnspilledCS1GPRs.empty()) {\n"
if src.count(anchor) != 1:
    raise SystemExit("Unexpected LLVM source")
Path('ARMFrameLowering.cpp').write_text(src.replace('using namespace llvm;','using namespace llvm;\n'+declaration).replace(anchor,anchor+code))
PY

clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -Igenerated -I"$arm" -c ARMFrameLowering.cpp -o frame.o
if [[ -n ${extra[0]:-} ]]; then
python3 - "$mode" "$join" <<'PY'
from pathlib import Path
import sys
src = Path("llvm-8.0.0.src/lib/CodeGen/MachineCSE.cpp").read_text()
changes = [
    ("using namespace llvm;", '''using namespace llvm;
static cl::opt<bool> CheckPHIPressure("cse-phi-pressure", cl::init(false),
    cl::desc("Account for live ranges on distinct incoming edges of a shared PHI"));'''),
    ("    SmallPtrSet<MachineInstr*, 8> CSUses;", """    MachineBasicBlock *RedundantBlock = MI->getParent();
    SmallPtrSet<MachineInstr*, 8> CSUses;"""),
    ("      if (!CSUses.count(&MI)) {", """      // PHI inputs are live on different edges. If the definitions
      // are neither local nor adjacent, run the existing profitability
      // checks even when the users are the same machine instruction.
      if (!CSUses.count(&MI) ||
          (CheckPHIPressure && MI.isPHI() && CSMI->getParent() != RedundantBlock &&
           !CSMI->getParent()->isSuccessor(RedundantBlock))) {"""),
]
for old, new in changes:
    if src.count(old) != 1:
        raise SystemExit("Unexpected MachineCSE source")
    src = src.replace(old, new)
if sys.argv[1] in ("--live-phi", "--store-order", "--frame-stores", "--shared-adds"):
    option = '''static cl::opt<bool> LivePHI("cse-live-phi", cl::init(false),
    cl::desc("Recognize register values already live on an incoming PHI edge"));'''
    anchor = "    HasPHI |= UseMI.isPHI();"
    code = '''    // A value consumed on a PHI edge is already live at the end
    // of the incoming block. It is also live through an immediate
    // predecessor if it is not defined in the incoming block itself.
    if (LivePHI && UseMI.isPHI()) {
      MachineBasicBlock *Here = MI->getParent();
      for (unsigned I = 1; I+1 < UseMI.getNumOperands(); I += 2) {
        if (!UseMI.getOperand(I).isReg() || UseMI.getOperand(I).isUndef() ||
            UseMI.getOperand(I).getReg() != CSReg ||
            !UseMI.getOperand(I+1).isMBB())
          continue;
        MachineBasicBlock *From = UseMI.getOperand(I+1).getMBB();
        if (Here == From ||
            (Here->isSuccessor(From) && CSMI->getParent() != From))
          return true;
      }
    }
'''
    if src.count(anchor) != 1 or src.count("using namespace llvm;") != 1:
        raise SystemExit("Unexpected MachineCSE PHI use")
    src = src.replace("using namespace llvm;", "using namespace llvm;\n"+option).replace(anchor, code+anchor)
if sys.argv[2] == "yes":
    anchor = "bool MachineCSE::runOnMachineFunction(MachineFunction &MF)"
    old = "  return PerformCSE(DT->getRootNode());"
    if src.count(anchor) != 1 or src.count(old) != 1:
        raise SystemExit("Unexpected MachineCSE entry point")
    extra = '''
// Eliminate a constant materialization at a join when both incoming
// blocks already produce that constant. Limit to a single outgoing PHI
// use so the regular register coalescer can merge the edge values.
static cl::opt<bool> ReuseJoinImmediates("reuse-join-immediates", cl::init(false),
  cl::desc("Reuse identical immediate values on both incoming edges"));

static bool joinImmediates(MachineFunction &MF, const TargetInstrInfo &TII,
                           MachineRegisterInfo &MRI) {
  auto eligible = [&](const MachineInstr &I) {
    if (!I.isMoveImmediate() || TII.isPredicated(I) || I.isBundled() || I.isTerminator() ||
        I.mayLoadOrStore() || I.hasUnmodeledSideEffects() ||
        I.getNumDefs() != 1 || !I.getOperand(0).isReg() ||
        I.getOperand(0).getSubReg() || I.getOperand(0).isDead() ||
        !TargetRegisterInfo::isVirtualRegister(I.getOperand(0).getReg()))
      return false;
    for (unsigned J = 1; J < I.getNumOperands(); ++J) {
      const MachineOperand &Op = I.getOperand(J);
      if (!Op.isImm() && !(Op.isReg() && !Op.getReg()))
        return false;
    }
    return true;
  };
  bool Changed = false;
  for (MachineBasicBlock &Block : MF) {
    if (Block.pred_size() != 2 || Block.isEHPad()) continue;
    for (auto It = Block.begin(), End = Block.end(); It != End;) {
      MachineInstr &MI = *It++;
      if (!eligible(MI)) continue;
      unsigned Out = MI.getOperand(0).getReg();
      if (!MRI.hasOneNonDBGUse(Out) || !MRI.use_nodbg_begin(Out)->getParent()->isPHI())
        continue;
      SmallVector<std::pair<MachineBasicBlock *, unsigned>, 2> Inputs;
      for (MachineBasicBlock *Pred : Block.predecessors()) {
        if (Pred == &Block || Pred->isEHPad()) break;
        for (MachineInstr &Other : reverse(*Pred)) {
          if (!eligible(Other) ||
              !MI.isIdenticalTo(Other, MachineInstr::IgnoreVRegDefs)) continue;
          unsigned In = Other.getOperand(0).getReg();
          if (MRI.getRegClass(In) != MRI.getRegClass(Out)) continue;
          Inputs.emplace_back(Pred, In);
          break;
        }
      }
      if (Inputs.size() != 2 || Inputs[0].first == Inputs[1].first) continue;
      auto Phi = BuildMI(Block, Block.begin(), MI.getDebugLoc(),
                         TII.get(TargetOpcode::PHI), Out);
      for (auto P : Inputs) {
        MRI.clearKillFlags(P.second);
        Phi.addReg(P.second).addMBB(P.first);
      }
      MI.eraseFromParent();
      Changed = true;
    }
  }
  return Changed;
}
'''
    src = '#include "llvm/CodeGen/MachineInstrBuilder.h"\n' + src.replace(anchor, extra+anchor).replace(
        old, """  bool Joined = ReuseJoinImmediates && joinImmediates(MF, *TII, *MRI);
  return PerformCSE(DT->getRootNode()) || Joined;""")
Path("MachineCSE.cpp").write_text(src)
PY
if [[ $sibling == yes ]]; then
  patch --batch --fuzz=0 -p1 < "$recipe/MachineCSE.cpp.patch"
fi
clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -Illvm-8.0.0.src/lib/CodeGen -c MachineCSE.cpp -o pressure.o
fi
if [[ ${#extra[@]} -ge 2 ]]; then
python3 - <<'PY'
from pathlib import Path
src = Path("llvm-8.0.0.src/lib/Transforms/Scalar/LoopStrengthReduce.cpp").read_text()
declaration = '''using namespace llvm;
static cl::opt<bool> KeepSimpleIV("lsr-keep-simple-iv", cl::init(false),
    cl::desc("Keep unit-stride integer counters compared for equality"));'''
guard = '''  // Already using unit-stride integer counters. Avoid replacing a
  // direct comparison with a negated or shifted induction variable.
  // Leave affine pointer recurrences and scaled indexing to normal LSR.
  if (KeepSimpleIV) {
    bool Simple = true, KeepComparison = false;
    for (const IVStrideUse &U : IU) {
      if (auto *CI = dyn_cast<ICmpInst>(U.getUser())) {
        // A solitary test against a nonzero bound can still benefit from
        // conversion to a countdown. Preserve an existing zero test or a
        // counter with multiple users instead.
        auto *Bound = dyn_cast<ConstantInt>(CI->getOperand(1));
        KeepComparison |= CI->isEquality() &&
                          (NumUsers > 1 || (Bound && Bound->isZero()));
      }
      const SCEV *S = IU.getExpr(U);
      // A base reloaded in the loop cannot be hoisted for pointer walking.
      if (auto *A = dyn_cast<SCEVAddExpr>(S))
        if (A->getNumOperands() == 2 && isa<SCEVUnknown>(A->getOperand(1)) &&
            !SE.isLoopInvariant(A->getOperand(1), L))
          S = A->getOperand(0);
      auto *AR = dyn_cast<SCEVAddRecExpr>(S);
      if (!AR || AR->getLoop() != L || !AR->getType()->isIntegerTy(32) ||
          !AR->isAffine() || !isa<SCEVConstant>(AR->getStart()) ||
          !(AR->getStepRecurrence(SE)->isOne() ||
            AR->getStepRecurrence(SE)->isAllOnesValue())) {
        Simple = false;
        break;
      }
    }
    if (Simple && KeepComparison)
      return;
  }
  OptimizeShadowIV();'''
for old, new in (("using namespace llvm;", declaration), ("  OptimizeShadowIV();", guard)):
    if src.count(old) != 1:
        raise SystemExit("Unexpected LoopStrengthReduce source")
    src = src.replace(old, new)
Path("LoopStrengthReduce.cpp").write_text(src)
PY
if [[ $indexed == yes ]]; then
  patch --batch --fuzz=0 -p1 < "$recipe/LoopStrengthReduce.cpp.patch"
fi
clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -Illvm-8.0.0.src/lib/Transforms/Scalar \
  -c LoopStrengthReduce.cpp -o iv.o
fi
if [[ ${#extra[@]} == 3 ]]; then
python3 - <<'PY'
from pathlib import Path
src = Path("llvm-8.0.0.src/lib/CodeGen/ScheduleDAGInstrs.cpp").read_text()
declaration = '''using namespace llvm;
static cl::opt<bool> AsmInputs("sched-asm-inputs", cl::init(false),
    cl::desc("Use target operand latency for explicit inline assembly inputs"));'''
anchor = "      if (!ImplicitPseudoDef && !ImplicitPseudoUse) {"
fix = '''      // Variadic inline assembly operands follow the descriptor's fixed
      // operands. Explicit register inputs still depend on their producer.
      if (AsmInputs && RegUse && RegUse->isInlineAsm() &&
          !RegUse->getOperand(UseOp).isImplicit())
        ImplicitPseudoUse = false;
'''
for old, new in (("using namespace llvm;", declaration), (anchor, fix+anchor)):
    if src.count(old) != 1:
        raise SystemExit("Unexpected ScheduleDAGInstrs source")
    src = src.replace(old, new)
Path("ScheduleDAGInstrs.cpp").write_text(src)
PY
if [[ $indexed == yes ]]; then
  patch --batch --fuzz=0 -p1 < "$recipe/ScheduleDAGInstrs.cpp.patch"
fi
if [[ $fields == yes ]]; then
  patch --batch --fuzz=0 -p1 < "$recipe/StoreInputs.cpp.patch"
fi
if [[ $read_test == yes ]]; then
  patch --batch --fuzz=0 -p1 < "$recipe/ReadTest.cpp.patch"
fi
clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -Illvm-8.0.0.src/lib/CodeGen \
  -c ScheduleDAGInstrs.cpp -o inputs.o
fi
if [[ $mode == --store-order || $mode == --frame-stores || $mode == --shared-adds ]]; then
python3 - "$mode" <<'PY'
from pathlib import Path
import sys
src = Path("llvm-8.0.0.src/lib/Target/ARM/ARMLoadStoreOptimizer.cpp").read_text()
anchor = "bool ARMPreAllocLoadStoreOpt::runOnMachineFunction(MachineFunction &Fn) {"
code = '''static cl::opt<bool> OrderStoreRuns("arm-order-store-runs", cl::init(false),
    cl::desc("Keep nearby independent word stores in increasing address order"));

static bool plainWordStore(const MachineInstr &MI) {
  if (MI.getOpcode() != ARM::STRi12 || !isMemoryOp(MI) ||
      MI.isBundled() || MI.hasUnmodeledSideEffects() ||
      MI.getOperand(3).getImm() != ARMCC::AL ||
      MI.getOperand(4).getReg() != 0 || MI.getNumOperands() != 5)
    return false;
  const auto &MMO = **MI.memoperands_begin();
  return !MMO.isAtomic() && MMO.getSize() == 4 &&
         getMemoryOpOffset(MI) >= 0 && getMemoryOpOffset(MI) % 4 == 0;
}

// LLVM groups adjacent words, but a scalar before a naturally aligned
// field can remain behind the group. Move it only across consecutive
// plain stores using the same unmodified base and distinct word offsets.
static bool orderStoreRuns(MachineBasicBlock &Block) {
  bool Changed = false;
  for (auto I = Block.begin(); I != Block.end(); ) {
    auto First = I++;
    if (!plainWordStore(*First))
      continue;
    unsigned Base = First->getOperand(1).getReg();
    int Start = getMemoryOpOffset(*First);
    int Next = Start + 4;
    while (I != Block.end() && plainWordStore(*I) &&
           I->getOperand(1).getReg() == Base && getMemoryOpOffset(*I) == Next) {
      Next += 4;
      ++I;
    }
    if (Next == Start + 4 || I == Block.end() || !plainWordStore(*I) ||
        I->getOperand(1).getReg() != Base)
      continue;
    int Earlier = getMemoryOpOffset(*I);
    if (Earlier % 8 || (Start - Earlier != 8 && Start - Earlier != 12))
      continue;
    I->clearKillInfo();
    auto Move = I++;
    Block.splice(First, &Block, Move);
    Changed = true;
  }
  return Changed;
}

'''
loop = """  for (MachineBasicBlock &MFI : Fn)
    Modified |= RescheduleLoadStoreInstrs(&MFI);"""
change = """  for (MachineBasicBlock &MFI : Fn) {
    Modified |= RescheduleLoadStoreInstrs(&MFI);
    if (OrderStoreRuns && !STI->isThumb())
      Modified |= orderStoreRuns(MFI);
  }"""
if sys.argv[1] in ("--frame-stores", "--shared-adds"):
    src = '#include "llvm/CodeGen/MachineFrameInfo.h"\n#include "llvm/IR/Instructions.h"\n' + src
    code += '''static cl::opt<bool> OrderFrameRuns("arm-order-frame-stores", cl::init(false),
    cl::desc("Issue adjacent A32 frame stores in ascending offset order"));

static bool plainFrameStore(const MachineInstr &MI) {
  if (MI.getOpcode() != ARM::STRi12 || !MI.getOperand(1).isFI() ||
      MI.getOperand(0).isUndef() || !MI.hasOneMemOperand() ||
      MI.isBundled() || MI.hasUnmodeledSideEffects() ||
      MI.getOperand(3).getImm() != ARMCC::AL ||
      MI.getOperand(4).getReg() != 0 || MI.getNumOperands() != 5)
    return false;
  const auto &MF = *MI.getParent()->getParent();
  int FI = MI.getOperand(1).getIndex();
  if (FI < 0)
    return false;
  const auto *Object = MF.getFrameInfo().getObjectAllocation(FI);
  if (!Object || !Object->getAllocatedType()->isStructTy())
    return false;
  unsigned Reg = MI.getOperand(0).getReg();
  if (!TargetRegisterInfo::isVirtualRegister(Reg))
    return false;
  // Leave constant initialization and bulk fills to the original scheduler.
  const auto *Def = MF.getRegInfo().getUniqueVRegDef(Reg);
  if (!Def || Def->isMoveImmediate())
    return false;
  // Leave self-linked list heads and parts of wider stores in place.
  for (const auto &Op : Def->operands())
    if (Op.isFI() && Op.getIndex() == FI)
      return false;
  const auto &MMO = **MI.memoperands_begin();
  if (MMO.getOffset() != 0 || !MMO.getValue())
    return false;
  auto *Ty = MMO.getValue()->getType();
  if (!Ty->isPointerTy())
    return false;
  auto *Field = Ty->getPointerElementType();
  if (!Field->isPointerTy() && !Field->isIntegerTy(32))
    return false;
  return !MMO.isVolatile() && !MMO.isAtomic() && MMO.getSize() == 4 &&
         MMO.getAlignment() >= 4 && getMemoryOpOffset(MI) >= 0 &&
         getMemoryOpOffset(MI) % 4 == 0;
}

// Reverse only uninterrupted, strictly descending runs of adjacent
// words in a single fixed stack object before frame elimination.
static bool orderFrameRuns(MachineBasicBlock &Block) {
  bool Changed = false;
  for (auto I = Block.begin(); I != Block.end(); ) {
    auto First = I++;
    if (!plainFrameStore(*First))
      continue;
    while (I != Block.end() && plainFrameStore(*I) &&
           I->getOperand(1).getIndex() == First->getOperand(1).getIndex() &&
           getMemoryOpOffset(*I) + 4 == getMemoryOpOffset(*First)) {
      First->clearKillInfo();
      I->clearKillInfo();
      auto Move = I++;
      Block.splice(First, &Block, Move);
      First = Move;
      Changed = true;
    }
  }
  return Changed;
}

'''
    change = change.replace("Modified |= orderStoreRuns(MFI);", """Modified |= orderStoreRuns(MFI);
    if (OrderFrameRuns && !STI->isThumb())
      Modified |= orderFrameRuns(MFI);""")
if src.count(anchor) != 1 or src.count(loop) != 1:
    raise SystemExit("Unexpected ARM load/store optimizer")
Path("ARMLoadStoreOptimizer.cpp").write_text(src.replace(anchor, code+anchor).replace(loop, change))
PY
if [[ $group == yes ]]; then
  patch --batch --fuzz=0 -p1 < "$recipe/ARMLoadStoreOptimizer.cpp.patch"
fi
if [[ $fields == yes ]]; then
  patch --batch --fuzz=0 -p1 < "$recipe/FieldInitializers.cpp.patch"
fi
clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -Igenerated -I"$arm" \
  -c ARMLoadStoreOptimizer.cpp -o ordering.o
extra+=(ordering.o)
fi
if [[ $mode == --shared-adds ]]; then
python3 - <<'PY'
from pathlib import Path
src = Path("llvm-8.0.0.src/lib/Transforms/InstCombine/InstCombineCompares.cpp").read_text()
option = '''#include "llvm/Support/CommandLine.h"
using namespace llvm;
static cl::opt<bool> KeepSharedICmpAdds("keep-shared-icmp-adds", cl::init(false),
    cl::desc("Avoid moving offsets off a shared addition in integer comparisons"));'''
anchor = "          if (AP1Abs.uge(AP2Abs)) {"
guard = '''          // Folding X + A < Y + B into X < Y + (B - A) cannot
          // eliminate the left add if it also feeds another user, e.g.
          // a loop-carried PHI. Keep the existing test in that case.
          if (KeepSharedICmpAdds && AP1Abs != AP2Abs &&
              !(AP1Abs.ugt(AP2Abs) ? BO1 : BO0)->hasOneUse())
            return nullptr;
'''
if src.count("using namespace llvm;") != 1 or src.count(anchor) != 1:
    raise SystemExit("Unexpected InstCombineCompares source")
Path("InstCombineCompares.cpp").write_text(src.replace("using namespace llvm;", option).replace(anchor, guard+anchor))
PY
clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -Illvm-8.0.0.src/lib/Transforms/InstCombine \
  -c InstCombineCompares.cpp -o compare.o
extra+=(compare.o)
fi
if [[ $group == yes ]]; then
  cp llvm-8.0.0.src/lib/CodeGen/LatencyPriorityQueue.cpp .
  patch --batch --fuzz=0 -p1 < "$recipe/LatencyPriorityQueue.cpp.patch"
  clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -c LatencyPriorityQueue.cpp -o latency.o
  extra+=(latency.o)
fi
if [[ $byte == yes ]]; then
  prebuilt/bin/llvm-tblgen -I "$arm" -I llvm-8.0.0.src/include -gen-callingconv "$arm/ARM.td" -o generated/ARMGenCallingConv.inc
  cp "$arm/ARMISelLowering.cpp" .
  patch --batch --fuzz=0 -p1 < "$recipe/ARMISelLowering.cpp.patch"
  clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -Igenerated -I"$arm" -c ARMISelLowering.cpp -o byte.o
  extra+=(byte.o)
fi
if [[ $remat == yes ]]; then
  cp llvm-8.0.0.src/lib/CodeGen/CalcSpillWeights.cpp .
  patch --batch --fuzz=0 -p1 < "$recipe/CalcSpillWeights.cpp.patch"
  clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -Illvm-8.0.0.src/lib/CodeGen -c CalcSpillWeights.cpp -o weights.o
  extra+=(weights.o)
fi
if [[ $power == yes ]]; then
  cp llvm-8.0.0.src/lib/CodeGen/SelectionDAG/DAGCombiner.cpp .
  patch --batch --fuzz=0 -p1 < "$recipe/DAGCombiner.cpp.patch"
  clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -Illvm-8.0.0.src/lib/CodeGen/SelectionDAG -c DAGCombiner.cpp -o dot.o
  extra+=(dot.o)
fi
if [[ $release == yes ]]; then
  cp llvm-8.0.0.src/lib/CodeGen/LatencyPriorityQueue.cpp .
  patch --batch --fuzz=0 -p1 < "$recipe/StoreRelease.cpp.patch"
  clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -c LatencyPriorityQueue.cpp -o latency.o
  extra+=(latency.o)
fi
if [[ $call_phi == yes ]]; then
  scalar=llvm-8.0.0.src/lib/Transforms/Scalar
  codegen=llvm-8.0.0.src/lib/CodeGen
  cp "$scalar/CorrelatedValuePropagation.cpp" "$scalar/GVN.cpp" "$codegen/RegAllocGreedy.cpp" .
  for file in CorrelatedValuePropagation GVN RegAllocGreedy; do
    patch --batch --fuzz=0 -p1 < "$recipe/$file.cpp.patch"
  done
  clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -I"$scalar" -c CorrelatedValuePropagation.cpp -o cvp.o
  clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -I"$scalar" -c GVN.cpp -o gvn.o
  clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -I"$codegen" -c RegAllocGreedy.cpp -o greedy.o
  extra+=(cvp.o gvn.o greedy.o)
fi
if [[ $join == yes ]]; then
python3 - <<'PY'
from pathlib import Path
src = Path("llvm-8.0.0.src/lib/CodeGen/LatencyPriorityQueue.cpp").read_text()
anchor = "bool latency_sort::operator()"
test = "  if (LHSLatency < RHSLatency) return true;"
if src.count(anchor) != 1 or src.count(test) != 1:
    raise SystemExit("Unexpected latency queue")
code = '''static cl::opt<bool> RootFanout("sched-root-fanout", cl::init(false),
    cl::desc("Prioritize independent immediate producers on long chains"));

// At equal height on long chains, prioritize ready immediate producers
// with independent data consumers. Retain normal priority for dependencies
// on ordering, anti-dependencies or a subsequent overwrite. A read-modify-
// write consumer can have both a data edge and an output edge.
static unsigned rootFanout(const SUnit *SU) {
  if (!SU->Preds.empty() || !SU->isInstr() || !SU->getInstr()->isMoveImmediate())
    return 0;
  unsigned Users = 0;
  for (const SDep &Edge : SU->Succs) {
    if (Edge.getKind() == SDep::Data) {
      ++Users;
      continue;
    }
    if (Edge.getKind() != SDep::Output) return 0;
    bool Tied = false;
    for (const SDep &Read : SU->Succs)
      Tied |= Read.getKind() == SDep::Data && Read.getSUnit() == Edge.getSUnit();
    if (!Tied) return 0;
  }
  return Users;
}

'''
tie = '''  if (RootFanout && LHSLatency == RHSLatency && LHSLatency > 2) {
    unsigned L = rootFanout(LHS), R = rootFanout(RHS);
    if (L != R) return L < R;
  }
'''
src = '#include "llvm/CodeGen/MachineInstr.h"\n#include "llvm/Support/CommandLine.h"\n' + src
Path("LatencyPriorityQueue.cpp").write_text(src.replace(anchor, code+anchor).replace(test, tie+test))
PY
clang++-14 $(prebuilt/bin/llvm-config --cxxflags) -DNDEBUG -O2 -w -c LatencyPriorityQueue.cpp -o latency.o
extra+=(latency.o)
fi
clang++-14 -fuse-ld=lld -no-pie -o bin/clang-8 driver/*.o frame.o "${extra[@]}" -Wl,--start-group prebuilt/lib/libclang*.a prebuilt/lib/libLLVM*.a prebuilt/lib/libPolly*.a -Wl,--end-group $(prebuilt/bin/llvm-config --system-libs)
bin/clang-8 --version
sha256sum bin/clang-8
