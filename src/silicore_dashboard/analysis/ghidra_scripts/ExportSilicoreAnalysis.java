// SPDX-FileCopyrightText: 2026 H2Lab Development Team
// SPDX-License-Identifier: Apache-2.0
// Export normalized static-analysis facts for Silicore.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.RefType;
import ghidra.util.task.TaskMonitor;
import java.io.BufferedInputStream;
import java.io.BufferedWriter;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;

public class ExportSilicoreAnalysis extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 4) {
            throw new IllegalArgumentException("Expected output path, image identity, digest and segment count");
        }
        String outputPath = args[0];
        String imageId = args[1];
        String inputDigest = args[2];
        int extraSegmentCount = Integer.parseInt(args[3]);
        if (args.length != 4 + (extraSegmentCount * 5)) {
            throw new IllegalArgumentException("Unexpected extra-segment arguments");
        }

        addExtraSegments(args, extraSegmentCount);
        analyzeChanges(currentProgram);
        Files.writeString(
            Path.of(outputPath),
            exportResult(imageId, inputDigest),
            StandardCharsets.UTF_8
        );
    }

    private void addExtraSegments(String[] args, int count) throws Exception {
        Memory memory = currentProgram.getMemory();
        int argumentIndex = 4;
        for (int index = 0; index < count; index++) {
            String sourcePath = args[argumentIndex++];
            String addressText = args[argumentIndex++];
            long size = Long.parseLong(args[argumentIndex++]);
            long fileOffset = Long.parseLong(args[argumentIndex++]);
            String expectedDigest = args[argumentIndex++];
            Address address = currentProgram.getAddressFactory()
                .getDefaultAddressSpace()
                .getAddress(addressText);

            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (
                InputStream source = new BufferedInputStream(new FileInputStream(sourcePath))
            ) {
                skipFully(source, fileOffset);
                try (DigestInputStream verified = new DigestInputStream(source, digest)) {
                    memory.createInitializedBlock(
                        "silicore_segment_" + String.format("%04d", index + 1),
                        address,
                        verified,
                        size,
                        monitor,
                        false
                    );
                }
            }
            if (!toHex(digest.digest()).equals(expectedDigest)) {
                throw new IllegalStateException("Firmware segment digest changed during analysis");
            }
        }
    }

    private void skipFully(InputStream input, long bytes) throws Exception {
        long remaining = bytes;
        while (remaining > 0) {
            long skipped = input.skip(remaining);
            if (skipped > 0) {
                remaining -= skipped;
                continue;
            }
            if (input.read() < 0) {
                throw new IllegalArgumentException("Firmware segment file offset is out of range");
            }
            remaining--;
        }
    }

    private String exportResult(String imageId, String inputDigest) throws Exception {
        StringBuilder json = new StringBuilder(1024 * 1024);
        json.append("{\"schema_version\":1,\"provider\":\"ghidra\",\"input\":{")
            .append("\"image_id\":").append(quote(imageId))
            .append(",\"sha256\":").append(quote(inputDigest))
            .append("},\"program\":{")
            .append("\"name\":").append(quote(currentProgram.getName()))
            .append(",\"format\":").append(quote(currentProgram.getExecutableFormat()))
            .append(",\"language_id\":")
            .append(quote(currentProgram.getLanguage().getLanguageID().toString()))
            .append(",\"compiler_spec_id\":")
            .append(quote(currentProgram.getCompilerSpec().getCompilerSpecID().toString()))
            .append(",\"endianness\":")
            .append(quote(currentProgram.getLanguage().isBigEndian() ? "big" : "little"))
            .append(",\"image_base\":").append(address(currentProgram.getImageBase()))
            .append("},\"functions\":[");

        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        boolean firstFunction = true;
        while (functions.hasNext()) {
            if (!firstFunction) {
                json.append(',');
            }
            firstFunction = false;
            appendFunction(json, functions.next());
        }
        return json.append("]}").toString();
    }

    private void appendFunction(StringBuilder json, Function function) throws Exception {
        json.append("{\"start\":").append(address(function.getEntryPoint()))
            .append(",\"end\":")
            .append(address(function.getBody().getMaxAddress().addNoWrap(1)))
            .append(",\"name\":").append(quote(function.getName()))
            .append(",\"instructions\":[");

        InstructionIterator instructions =
            currentProgram.getListing().getInstructions(function.getBody(), true);
        boolean firstInstruction = true;
        StringBuilder memoryReferences = new StringBuilder();
        StringBuilder calls = new StringBuilder();
        boolean firstMemoryReference = true;
        boolean firstCall = true;
        while (instructions.hasNext()) {
            Instruction instruction = instructions.next();
            if (!firstInstruction) {
                json.append(',');
            }
            firstInstruction = false;
            appendInstruction(json, instruction);
            for (Reference reference : instruction.getReferencesFrom()) {
                RefType type = reference.getReferenceType();
                if (reference.isMemoryReference()) {
                    if (!firstMemoryReference) {
                        memoryReferences.append(',');
                    }
                    firstMemoryReference = false;
                    memoryReferences.append("{\"source\":")
                        .append(address(instruction.getAddress()))
                        .append(",\"target\":").append(address(reference.getToAddress()))
                        .append(",\"kind\":").append(quote(type.getName())).append('}');
                }
                if (type.isCall()) {
                    if (!firstCall) {
                        calls.append(',');
                    }
                    firstCall = false;
                    Function target = currentProgram.getFunctionManager()
                        .getFunctionAt(reference.getToAddress());
                    calls.append("{\"source\":").append(address(instruction.getAddress()))
                        .append(",\"target\":").append(address(reference.getToAddress()))
                        .append(",\"target_name\":")
                        .append(target == null ? "null" : quote(target.getName()))
                        .append('}');
                }
            }
        }
        json.append("],\"memory_references\":[").append(memoryReferences)
            .append("],\"calls\":[").append(calls)
            .append("],\"basic_blocks\":[");
        appendBasicBlocks(json, function);
        json.append("]}");
    }

    private void appendInstruction(StringBuilder json, Instruction instruction) throws Exception {
        json.append("{\"address\":").append(address(instruction.getAddress()))
            .append(",\"bytes\":").append(quote(toHex(instruction.getParsedBytes())))
            .append(",\"mnemonic\":").append(quote(instruction.getMnemonicString()))
            .append(",\"operands\":[");
        for (int index = 0; index < instruction.getNumOperands(); index++) {
            if (index > 0) {
                json.append(',');
            }
            json.append(quote(instruction.getDefaultOperandRepresentation(index)));
        }
        json.append("]}");
    }

    private void appendBasicBlocks(StringBuilder json, Function function) throws Exception {
        BasicBlockModel model = new BasicBlockModel(currentProgram);
        CodeBlockIterator blocks =
            model.getCodeBlocksContaining(function.getBody(), TaskMonitor.DUMMY);
        boolean firstBlock = true;
        while (blocks.hasNext()) {
            CodeBlock block = blocks.next();
            if (!firstBlock) {
                json.append(',');
            }
            firstBlock = false;
            json.append("{\"start\":").append(address(block.getMinAddress()))
                .append(",\"end\":").append(address(block.getMaxAddress().addNoWrap(1)))
                .append(",\"successors\":[");
            CodeBlockReferenceIterator destinations = block.getDestinations(TaskMonitor.DUMMY);
            boolean firstSuccessor = true;
            while (destinations.hasNext()) {
                CodeBlockReference destination = destinations.next();
                if (!firstSuccessor) {
                    json.append(',');
                }
                firstSuccessor = false;
                json.append(address(destination.getDestinationAddress()));
            }
            json.append("]}");
        }
    }

    private String address(Address value) {
        return Long.toUnsignedString(value.getOffset());
    }

    private String toHex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            result.append(String.format("%02x", value & 0xff));
        }
        return result.toString();
    }

    private String quote(String value) {
        StringBuilder result = new StringBuilder(value.length() + 2);
        result.append('"');
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            switch (character) {
                case '"':
                    result.append("\\\"");
                    break;
                case '\\':
                    result.append("\\\\");
                    break;
                case '\b':
                    result.append("\\b");
                    break;
                case '\f':
                    result.append("\\f");
                    break;
                case '\n':
                    result.append("\\n");
                    break;
                case '\r':
                    result.append("\\r");
                    break;
                case '\t':
                    result.append("\\t");
                    break;
                default:
                    if (character < 0x20) {
                        result.append(String.format("\\u%04x", (int) character));
                    } else {
                        result.append(character);
                    }
            }
        }
        return result.append('"').toString();
    }
}
