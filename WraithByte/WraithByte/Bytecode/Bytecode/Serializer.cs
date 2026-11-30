using WraithByte.Bytecode.IR;
using WraithByte.Obfuscation;
using WraithByte.Obfuscation.VM;
using WraithByte.Obfuscation.Dynamic;
using System.Numerics;
using System.Buffers.Binary;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace WraithByte.Bytecode
{
    public class Serializer
    {
        private const int NullColumnSentinel = int.MinValue;

        private readonly ObfuscationContext _context;
        private readonly ObfuscationSettings _settings;
        private readonly List<VOpcode> _virtuals;
        private readonly Encoding _luaEncoding = Encoding.GetEncoding(28591);

        private sealed class PreparedChunk
        {
            public Chunk Chunk = null!;
            public int ChunkId;
            public int[] EnumCol = Array.Empty<int>();
            public int[] ACol = Array.Empty<int>();
            public int[] BCol = Array.Empty<int>();
            public int[] CCol = Array.Empty<int>();
            public int[] BxCol = Array.Empty<int>();
            public int[] ECol = Array.Empty<int>();
            public int[] FCol = Array.Empty<int>();
            public int[] DataCol = Array.Empty<int>();
            public int UserCodeStartPc1Based;
            public int GateSwitchPc1Based = -1;
            public int GateSwitchTrueB;
            public uint GateSwitchSlot = 3;
            public uint OpcodeKey;
            public uint OpcodeStep;
            public byte OpcodeMode;
        }

        private sealed class SiteInfo
        {
            public int ChildId;
            public int NeedsFrame;
            public uint[] EncodedDescriptor = Array.Empty<uint>();
            public readonly List<int> CallPcs = new();
            public int PrimaryPc1Based;
            public int PrimaryOpcode;
        }

        public Serializer(ObfuscationContext context, ObfuscationSettings settings, List<VOpcode> virtuals)
        {
            _context = context;
            _settings = settings;
            _virtuals = virtuals;
        }

        public byte[] SerializeLChunk(Chunk headChunk)
        {
            var childList = new List<Chunk>();
            var childIds = new Dictionary<Chunk, int>();
            CollectChildren(headChunk, childList, childIds);

            EnsureGateBlobSlot(headChunk);

            var sites = new Dictionary<int, SiteInfo>();
            var preparedMain = PrepareChunk(headChunk, 0, childIds, sites);

            if (preparedMain.GateSwitchPc1Based > 0)
                BuildAndEncryptGatePatches(preparedMain, headChunk);

            var preparedChildren = new PreparedChunk[childList.Count];
            for (int i = 0; i < childList.Count; i++)
                preparedChildren[i] = PrepareChunk(childList[i], i + 1, childIds, sites);

            using var ms = new MemoryStream();
            WriteUInt32(ms, _context.BuildSeed);
            WriteUInt32(ms, (uint)childList.Count);

            byte[] mainBytes = EncodePreparedChunk(preparedMain, headChunk);
            WriteUInt32(ms, (uint)mainBytes.Length);
            ms.Write(mainBytes, 0, mainBytes.Length);

            WriteUInt32(ms, (uint)childList.Count);
            for (int childId = 1; childId <= childList.Count; childId++)
            {
                if (!sites.TryGetValue(childId, out var site))
                {
                    site = new SiteInfo
                    {
                        ChildId = childId,
                        NeedsFrame = childList[childId - 1].UpvalueCount > 0 ? 1 : 0,
                        EncodedDescriptor = Array.Empty<uint>()
                    };
                }

                WriteUInt32(ms, (uint)childId);
                ms.WriteByte((byte)site.NeedsFrame);
                WriteUInt32(ms, (uint)site.EncodedDescriptor.Length);
                foreach (uint d in site.EncodedDescriptor)
                    WriteUInt32(ms, d);
                WriteUInt32(ms, (uint)site.CallPcs.Count);
                foreach (int pc in site.CallPcs)
                    WriteUInt32(ms, (uint)pc);
            }

            WriteSegments(ms, preparedChildren, childList, sites);

            return ms.ToArray();
        }

        private static void CollectChildren(Chunk root, List<Chunk> childList, Dictionary<Chunk, int> childIds)
        {
            foreach (var sub in root.Functions)
            {
                if (!childIds.ContainsKey(sub))
                {
                    childList.Add(sub);
                    childIds[sub] = childList.Count;
                    CollectChildren(sub, childList, childIds);
                }
            }
        }

        private static void EnsureGateBlobSlot(Chunk headChunk)
        {
            var gateConst = headChunk.Constants.FirstOrDefault(c => c.IsGateBlob);
            if (gateConst == null)
                return;

            headChunk.Constants.Remove(gateConst);
            while (headChunk.Constants.Count < 26)
            {
                headChunk.Constants.Add(new Constant
                {
                    Type = ConstantType.Number,
                    Data = (double)RandomNumberGenerator.GetInt32(1000, 999999),
                    TamperConstant = true
                });
            }

            if (headChunk.Constants.Count == 26)
                headChunk.Constants.Add(gateConst);
            else
                headChunk.Constants.Insert(26, gateConst);

            headChunk.UpdateMappings();
            foreach (var inst in headChunk.Instructions)
                inst.UpdateReferences();
        }

        private PreparedChunk PrepareChunk(
            Chunk chunk,
            int chunkId,
            Dictionary<Chunk, int> childIds,
            Dictionary<int, SiteInfo> sites)
        {
            chunk.UpdateMappings();
            foreach (var inst in chunk.Instructions)
                inst.UpdateReferences();

            int userCodeStart = chunk.UserCodeStartPc;
            if (chunk.FinalAntiTamperInstruction != null &&
                chunk.InstructionMap.TryGetValue(chunk.FinalAntiTamperInstruction, out int atEndIdx))
            {
                userCodeStart = atEndIdx + 2;
            }

            int n = chunk.Instructions.Count;
            var prepared = new PreparedChunk
            {
                Chunk = chunk,
                ChunkId = chunkId,
                EnumCol = new int[n],
                ACol = new int[n],
                BCol = new int[n],
                CCol = new int[n],
                BxCol = new int[n],
                ECol = new int[n],
                FCol = new int[n],
                DataCol = new int[n],
                UserCodeStartPc1Based = userCodeStart
            };

            var metadata = OperandVariantGenerator.Metadata(chunk);
            if (_settings.DynamicOpcodeStructure)
            {
                prepared.OpcodeKey = BinaryPrimitives.ReadUInt32LittleEndian(RandomNumberGenerator.GetBytes(4));
                prepared.OpcodeStep = (uint)RandomNumberGenerator.GetInt32(1, 65536);
                prepared.OpcodeMode = (byte)RandomNumberGenerator.GetInt32(3);
                _settings.Statistics.PrototypeOpcodeMaps++;
            }
            _context.LayoutDescriptions.Add($"prototype:{chunkId}:{prepared.OpcodeKey}:{prepared.OpcodeStep}:{prepared.OpcodeMode}");
            var closureTargets = new Dictionary<Instruction, Chunk>();
            for (int i = 0; i < n; i++)
            {
                var inst = chunk.Instructions[i];
                if (inst.OpCode == Opcode.Closure && inst.B >= 0 && inst.B < chunk.Functions.Count)
                    closureTargets[inst] = chunk.Functions[inst.B];
            }

            for (int i = 0; i < n; i++)
            {
                var inst = chunk.Instructions[i];
                if (inst.InstructionType == InstructionType.Data)
                {
                    prepared.DataCol[i] = inst.Data;
                    continue;
                }

                inst.UpdateReferences();

                var cData = inst.CustomData;
                int opCode = (int)inst.OpCode;

                if (cData != null)
                {
                    var virtualOpcode = cData.Opcode;
                    opCode = virtualOpcode.VIndex;

                    if (!inst.Mutated && !cData.Preprocessed)
                    {
                        cData.Mutated = true;
                        inst.Mutated = true;
                        virtualOpcode.Mutate(inst);
                    }

                    if (cData.NopAfterMutate)
                        opCode = 1;
                }

                if (inst.HasObfuscation)
                    ApplyObfuscationPass(chunk.Instructions, inst, i, ref opCode);

                int a = inst.A;
                int b = inst.B;
                int c = inst.C;
                int e = inst.E;
                int f = inst.F;

                if (closureTargets.TryGetValue(inst, out var targetChild))
                {
                    int childId = childIds[targetChild];
                    b = childId - 1;
                    inst.B = b;

                    int pc1 = i + 1;
                    RecordClosureSite(chunk.Instructions, i, pc1, opCode, childId, targetChild, sites);
                }

                if (inst == chunk.GateSwitchInstruction)
                {
                    prepared.GateSwitchPc1Based = i + 1;
                    prepared.GateSwitchTrueB = b;
                    b = i + 1;
                }

                if (inst.InstructionType != InstructionType.AsBx &&
                    inst.InstructionType != InstructionType.AsBxC &&
                    inst.InstructionType != InstructionType.ABx &&
                    inst.InstructionType != InstructionType.ABC)
                {
                }

                prepared.EnumCol[i] = opCode;
                prepared.ACol[i] = a;
                prepared.BCol[i] = b;
                prepared.CCol[i] = c;
                prepared.BxCol[i] = 0;
                prepared.ECol[i] = e;
                prepared.FCol[i] = f;
                prepared.DataCol[i] = 0;
                _settings.Statistics.RawInstructionWordsDiscarded++;
            }
            // Encode physical columns only now: IR references and captures stay logical.
            for (int i = 0; i < n; i++)
            {
                var instruction = chunk.Instructions[i];
                if (!metadata.Contains(instruction) && instruction.CustomData?.Opcode is OperandVariantOpcode variant)
                {
                    var row = variant.EncodeRow(new[] { prepared.ACol[i], prepared.BCol[i], prepared.CCol[i], prepared.ECol[i], prepared.FCol[i] }, i + 1);
                    prepared.ACol[i] = row[0]; prepared.BCol[i] = row[1]; prepared.CCol[i] = row[2]; prepared.ECol[i] = row[3]; prepared.FCol[i] = row[4];
                    if (instruction == chunk.GateSwitchInstruction)
                    {
                        prepared.GateSwitchSlot = (uint)variant.PhysicalColumn(1);
                        prepared.GateSwitchTrueB = variant.Encode(1, prepared.GateSwitchTrueB, i + 1);
                    }
                }
                uint mask = unchecked(prepared.OpcodeKey + (uint)(i + 1) * prepared.OpcodeStep);
                uint opcode = (uint)prepared.EnumCol[i];
                uint encoded = prepared.OpcodeMode switch
                {
                    0 => opcode ^ mask,
                    1 => unchecked(opcode + mask),
                    _ => BitOperations.RotateLeft(opcode ^ mask, (int)(prepared.OpcodeKey % 31) + 1)
                };
                prepared.EnumCol[i] = unchecked((int)encoded);
            }
            return prepared;
        }

        private static void ApplyObfuscationPass(
            List<Instruction> instructions,
            Instruction inst,
            int currentPC,
            ref int opCode)
        {
            switch (inst.ObfuscationType)
            {
                case ObfuscationType.DynamicHandler:
                {
                    var targetInstruction = instructions[currentPC + 5];
                    var jumpInstruction = instructions[currentPC + 4];
                    var updateInstruction = instructions[currentPC + 2];
                    var getEnumInst = instructions[currentPC + 1];
                    targetInstruction.Untouched = true;
                    inst.B = 5;

                    var updateCData = targetInstruction.CustomData;
                    int updateOpcode = (int)targetInstruction.OpCode;

                    if (updateCData != null)
                    {
                        var virtualOpcode = updateCData.Opcode;
                        virtualOpcode.Mutate(targetInstruction);
                        updateOpcode = virtualOpcode.VIndex;
                        updateCData.Preprocessed = true;
                        targetInstruction.Mutated = true;
                        updateCData.Mutated = true;
                    }

                    if (getEnumInst.CustomData?.Opcode != null)
                        jumpInstruction.B = getEnumInst.CustomData.Opcode.VIndex;

                    updateInstruction.C = updateOpcode;
                    if (targetInstruction.CustomData != null)
                        targetInstruction.CustomData.NopAfterMutate = true;
                    break;
                }

                case ObfuscationType.Polymorphic:
                {
                    if (!inst.HasPolymorphicData)
                        break;

                    inst.Untouched = true;
                    var data = inst.PolymorphicData;
                    if (data.Virtual != null)
                        opCode = data.Virtual.VIndex;

                    if (!data.DontOffsetA) inst.A += data.IsASubtract ? data.OffsetA : -data.OffsetA;
                    if (!data.DontOffsetB) inst.B += data.IsBSubtract ? data.OffsetB : -data.OffsetB;
                    if (!data.DontOffsetC) inst.C += data.IsCSubtract ? data.OffsetC : -data.OffsetC;
                    if (!data.DontOffsetE) inst.E += data.IsESubtract ? data.OffsetE : -data.OffsetE;
                    if (!data.DontOffsetF) inst.F += data.IsFSubtract ? data.OffsetF : -data.OffsetF;
                    inst.OpCode = Opcode.Polymorphic;
                    break;
                }

                case ObfuscationType.Redirect:
                {
                    var targetInstruction = instructions[currentPC + 3];
                    var updateInstruction = instructions[currentPC + 1];
                    var updateCData = targetInstruction.CustomData;
                    int updateOpcode = (int)targetInstruction.OpCode;
                    if (updateCData != null)
                    {
                        var virtualOpcode = updateCData.Opcode;
                        virtualOpcode.Mutate(targetInstruction);
                        updateOpcode = virtualOpcode.VIndex;
                        updateCData.Preprocessed = true;
                        targetInstruction.Mutated = true;
                        updateCData.Mutated = true;
                    }
                    updateInstruction.B = updateOpcode;
                    if (targetInstruction.CustomData != null)
                        targetInstruction.CustomData.NopAfterMutate = true;
                    break;
                }

                case ObfuscationType.ResetOpcodeData:
                {
                    if (currentPC + 4 >= instructions.Count) break;
                    var targetInstruction = instructions[currentPC + 4];
                    var updateCData = targetInstruction.CustomData;
                    if (updateCData != null && !targetInstruction.Mutated && !updateCData.Preprocessed)
                    {
                        updateCData.Opcode.Mutate(targetInstruction);
                        updateCData.Preprocessed = true;
                        targetInstruction.Mutated = true;
                        updateCData.Mutated = true;
                    }
                    if (currentPC + 3 < instructions.Count &&
                        instructions[currentPC + 3].OpCode == Opcode.PushEnumKey &&
                        updateCData != null)
                    {
                        opCode = updateCData.Opcode.VIndex;
                        updateCData.NopAfterMutate = true;
                    }
                    break;
                }

                case ObfuscationType.RegisterReload:
                {
                    var targetInstruction = instructions[currentPC + 1];
                    var updateCData = targetInstruction.CustomData;
                    if (updateCData != null && !targetInstruction.Mutated && !updateCData.Preprocessed)
                    {
                        updateCData.Opcode.Mutate(targetInstruction);
                        updateCData.Preprocessed = true;
                        targetInstruction.Mutated = true;
                        updateCData.Mutated = true;
                    }
                    break;
                }

                case ObfuscationType.ShuffleAB:
                    (inst.A, inst.B) = (inst.B, inst.A);
                    break;
                case ObfuscationType.ShuffleAC:
                    (inst.A, inst.C) = (inst.C, inst.A);
                    break;
                case ObfuscationType.ShuffleABC:
                    (inst.A, inst.B, inst.C) = (inst.B, inst.C, inst.A);
                    break;
                case ObfuscationType.ShuffleBAC:
                    (inst.B, inst.A, inst.C) = (inst.A, inst.C, inst.B);
                    break;
                case ObfuscationType.ShuffleBC:
                    (inst.B, inst.C) = (inst.C, inst.B);
                    break;
            }
        }

        private void RecordClosureSite(
            List<Instruction> parentInstructions,
            int instIndex,
            int pc1Based,
            int closureEnum,
            int childId,
            Chunk targetChild,
            Dictionary<int, SiteInfo> sites)
        {
            if (sites.TryGetValue(childId, out var existing))
            {
                existing.CallPcs.Add(pc1Based);
                return;
            }

            int needsFrame = targetChild.UpvalueCount > 0 ? 1 : 0;
            uint[] p = _context.LcgParams;
            uint frameKey = needsFrame != 0 ? WbpContainer.Lcg((uint)childId, p[1], p[2]) : 0u;

            int count = targetChild.UpvalueCount;
            uint[] encoded = new uint[count];
            for (int u = 1; u <= count; u++)
            {
                bool fromFrame = true;
                int srcIdx = 0;
                if (instIndex + u < parentInstructions.Count)
                {
                    var uv = parentInstructions[instIndex + u];
                    fromFrame = uv.OpCode == Opcode.Move;
                    srcIdx = uv.B;
                }

                uint plainDesc = ((uint)srcIdx << 2) | (fromFrame ? 1u : 0u);
                uint frameDelta = needsFrame != 0 ? WbpContainer.Lcg((uint)u, p[8], frameKey) : 0u;
                encoded[u - 1] = unchecked(plainDesc + frameDelta);
            }

            var site = new SiteInfo
            {
                ChildId = childId,
                NeedsFrame = needsFrame,
                EncodedDescriptor = encoded,
                PrimaryPc1Based = pc1Based,
                PrimaryOpcode = closureEnum
            };
            site.CallPcs.Add(pc1Based);
            sites[childId] = site;
        }

        private void BuildAndEncryptGatePatches(PreparedChunk preparedMain, Chunk headChunk)
        {
            var patches = new List<(uint pc, uint slot, uint tag, uint val)>();

            patches.Add((
                (uint)preparedMain.GateSwitchPc1Based,
                preparedMain.GateSwitchSlot,
                preparedMain.GateSwitchTrueB < 0 ? 1u : 0u,
                unchecked((uint)preparedMain.GateSwitchTrueB)
            ));

            int added = 0;
            int startIdx = Math.Max(0, preparedMain.UserCodeStartPc1Based - 1);
            for (int i = startIdx; i < headChunk.Instructions.Count && added < 64; i++)
            {
                var inst = headChunk.Instructions[i];
                if (inst.InstructionType == InstructionType.Data ||
                    inst.HasPolymorphicData ||
                    inst.HasObfuscation)
                    continue;

                if (inst.OpCode is Opcode.Closure or Opcode.SetList or Opcode.Move or Opcode.GetUpval)
                    continue;

                int pc1 = i + 1;
                uint slot = (added % 2 == 0) ? 2u : 3u;
                int trueVal = slot == 2u ? preparedMain.ACol[i] : preparedMain.BCol[i];

                if (slot == 2u)
                    preparedMain.ACol[i] = NullColumnSentinel;
                else
                    preparedMain.BCol[i] = NullColumnSentinel;

                patches.Add((
                    (uint)pc1,
                    slot,
                    trueVal < 0 ? 1u : 0u,
                    unchecked((uint)trueVal)
                ));
                added++;
            }

            using var plainMs = new MemoryStream(12 + patches.Count * 16);
            WriteUInt32(plainMs, (uint)patches.Count);
            WriteUInt32(plainMs, ObfuscationContext.GateMagic);
            foreach (var (pc, slot, tag, val) in patches)
            {
                WriteUInt32(plainMs, pc);
                WriteUInt32(plainMs, slot);
                WriteUInt32(plainMs, tag);
                WriteUInt32(plainMs, val);
            }

            byte[] body = plainMs.ToArray();
            uint checksum = WbpContainer.PayloadHash(body, 0, body.Length);
            WriteUInt32(plainMs, checksum);
            byte[] plainBytes = plainMs.ToArray();

            var gateConst = headChunk.Constants.First(c => c.IsGateBlob);
            // The patch record is protected by the same AEAD constant envelope.
            gateConst.Data = _luaEncoding.GetString(plainBytes);
        }

        private byte[] EncodePreparedChunk(PreparedChunk prepared, Chunk chunk)
        {
            using var ms = new MemoryStream();
            ms.WriteByte(chunk.UpvalueCount);
            ms.WriteByte(chunk.ParameterCount);
            ms.WriteByte(chunk.VarargFlag);
            ms.WriteByte(chunk.StackSize);
            WriteUInt32(ms, prepared.OpcodeKey);
            WriteUInt32(ms, prepared.OpcodeStep);
            ms.WriteByte(prepared.OpcodeMode);

            WriteUInt32(ms, (uint)chunk.Constants.Count);
            for (int i = 0; i < chunk.Constants.Count; i++)
            {
                var constant = chunk.Constants[i];
                byte[] cipher = _context.Cipher.ProtectConstant(constant, prepared.ChunkId, i);
                ms.WriteByte(5);
                WriteUInt32(ms, (uint)prepared.ChunkId);
                WriteUInt32(ms, (uint)i);
                WriteUInt32(ms, (uint)cipher.Length);
                ms.Write(cipher);
                constant.IsEncrypted = true;
                _settings.Statistics.EncryptedConstantCount++;
                _settings.Statistics.ConstantCiphertextBytes += cipher.Length;
                switch (constant.Type)
                {
                    case ConstantType.String: _settings.Statistics.EncryptedStringCount++; break;
                    case ConstantType.Number: _settings.Statistics.EncryptedNumberCount++; break;
                    case ConstantType.Boolean: _settings.Statistics.EncryptedBooleanCount++; break;
                    case ConstantType.Nil: _settings.Statistics.EncryptedNilCount++; break;
                }
            }

            int count = chunk.Instructions.Count;
            WriteUInt32(ms, (uint)count);
            WriteColumn(ms, prepared.EnumCol, allowNull: false);
            WriteColumn(ms, prepared.ACol);
            WriteColumn(ms, prepared.BCol);
            WriteColumn(ms, prepared.CCol);
            WriteColumn(ms, prepared.BxCol);
            WriteColumn(ms, prepared.ECol);
            WriteColumn(ms, prepared.FCol);
            WriteColumn(ms, prepared.DataCol);

            return ms.ToArray();
        }

        private void WriteSegments(
            Stream outer,
            PreparedChunk[] preparedChildren,
            List<Chunk> childList,
            Dictionary<int, SiteInfo> sites)
        {
            int m = preparedChildren.Length;
            int segCount = Math.Max(1, _context.SegmentCount);
            WriteUInt32(outer, (uint)segCount);

            if (m == 0)
            {
                for (int s = 0; s < segCount; s++)
                {
                    WriteUInt32(outer, 0u);
                    WriteUInt32(outer, (uint)(_context.WideKind ^ 1));
                    WriteUInt32(outer, 0u);
                    WriteUInt32(outer, (uint)RandomNumberGenerator.GetInt32(17, 199));
                    WriteUInt32(outer, ObfuscationContext.NextU32());
                    WriteUInt32(outer, 0u);
                }
                return;
            }

            int baseSize = m / segCount;
            int rem = m % segCount;
            int cursor = 0;
            uint[] p = _context.LcgParams;

            for (int s = 0; s < segCount; s++)
            {
                int span = baseSize + (s < rem ? 1 : 0);
                int first = cursor;
                cursor += span;

                uint stride = (uint)RandomNumberGenerator.GetInt32(17, 199);
                uint segmentSalt = ObfuscationContext.NextU32();
                int kind = _context.WideKind ^ 1;

                using var blobMs = new MemoryStream();
                uint[] packedA = new uint[span];
                uint[] packedB = new uint[span];
                uint[] checksums = new uint[span];

                for (int slotIdx = 0; slotIdx < span; slotIdx++)
                {
                    int slot = slotIdx + 1;
                    int childId = first + slot;
                    var childPrepared = preparedChildren[childId - 1];
                    var childChunk = childList[childId - 1];

                    byte[] plainChild = EncodePreparedChunk(childPrepared, childChunk);

                    uint offset1Based = (uint)(blobMs.Length + 1);
                    uint pb = (uint)RandomNumberGenerator.GetInt32(100, 9999);
                    uint pa = unchecked(offset1Based + pb * stride);
                    uint checksum = WbpContainer.U32((long)offset1Based + pb + slot + segmentSalt);

                    sites.TryGetValue(childId, out var site);
                    uint callPc = (uint)(site?.PrimaryPc1Based ?? 1);
                    uint callOp = (uint)(site?.PrimaryOpcode ?? 0);

                    uint siteKey = WbpContainer.Lcg(unchecked(callPc + (uint)childId) ^ callOp, p[5], p[6]);
                    uint protoKey = WbpContainer.XorThenLcg(_context.BuildSeed, unchecked(checksum + (uint)childId + siteKey), p[5], p[6]);

                    byte[] framed = new byte[4 + plainChild.Length];
                    BitConverter.GetBytes(plainChild.Length).CopyTo(framed, 0);
                    Array.Copy(plainChild, 0, framed, 4, plainChild.Length);

                    uint k = protoKey;
                    for (int bi = 0; bi < framed.Length; bi++)
                    {
                        k = WbpContainer.Lcg(k, p[1], p[2]);
                        byte kb = (byte)((k >> 16) & 0xFF);
                        blobMs.WriteByte((byte)(framed[bi] ^ kb));
                    }

                    packedA[slotIdx] = pa;
                    packedB[slotIdx] = pb;
                    checksums[slotIdx] = checksum;
                }

                byte[] blob = blobMs.ToArray();
                WriteUInt32(outer, (uint)first);
                WriteUInt32(outer, (uint)kind);
                WriteUInt32(outer, (uint)span);
                WriteUInt32(outer, stride);
                WriteUInt32(outer, segmentSalt);

                for (int i = 0; i < span; i++) WriteUInt32(outer, packedA[i]);
                for (int i = 0; i < span; i++) WriteUInt32(outer, packedB[i]);
                for (int i = 0; i < span; i++) WriteUInt32(outer, checksums[i]);

                WriteUInt32(outer, (uint)blob.Length);
                outer.Write(blob, 0, blob.Length);
            }
        }

        private static void WriteColumn(Stream ms, int[] col, bool allowNull = true)
        {
            for (int i = 0; i < col.Length; i++)
            {
                int val = col[i];
                if (allowNull && val == NullColumnSentinel)
                {
                    ms.WriteByte(0);
                }
                else if (val >= 0 && val < 252)
                {
                    ms.WriteByte((byte)(val + 1));
                }
                else
                {
                    ms.WriteByte(255);
                    byte[] bytes = BitConverter.GetBytes(val);
                    ms.Write(bytes, 0, 4);
                }
            }
        }

        private static void WriteUInt32(Stream ms, uint v)
        {
            byte[] b = BitConverter.GetBytes(v);
            ms.Write(b, 0, 4);
        }
    }
}
