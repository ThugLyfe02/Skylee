// Fixed, operator-reviewed headless report. This script never executes a sample.
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;
import com.google.gson.Gson;

public class BoundedFunctions extends HeadlessScript {
    @Override
    protected void run() throws Exception {
        Map<String, Object> report = new LinkedHashMap<>();
        report.put("analyzer", "ghidra");
        report.put("language_id", currentProgram.getLanguageID().toString());
        report.put("compiler_spec_id", currentProgram.getCompilerSpec().getCompilerSpecID().toString());
        report.put("analysis_timed_out", analysisTimeoutOccurred());
        report.put("function_count", currentProgram.getFunctionManager().getFunctionCount());
        report.put("function_limit", 128);
        report.put("decompilation_limit", 16);
        report.put("decompilation_is_reconstruction", true);
        ArrayList<Map<String, Object>> rows = new ArrayList<>();
        DecompInterface decompiler = new DecompInterface();
        boolean available = decompiler.openProgram(currentProgram);
        try {
            FunctionIterator iterator = currentProgram.getFunctionManager().getFunctions(true);
            while (iterator.hasNext() && rows.size() < 128 && !monitor.isCancelled()) {
                Function function = iterator.next();
                Map<String, Object> row = new LinkedHashMap<>();
                String name = function.getName();
                row.put("name", name.substring(0, Math.min(name.length(), 256)));
                row.put("entry", function.getEntryPoint().toString());
                row.put("body_address_count", function.getBody().getNumAddresses());
                row.put("external", function.isExternal());
                if (available && rows.size() < 16 && !function.isExternal()) {
                    DecompileResults result = decompiler.decompileFunction(function, 1, monitor);
                    row.put("decompilation_completed", result.decompileCompleted());
                    if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                        String text = result.getDecompiledFunction().getC();
                        row.put("decompiled_c", text.substring(0, Math.min(text.length(), 4096)));
                        row.put("decompiled_c_truncated", text.length() > 4096);
                    }
                }
                rows.add(row);
            }
            report.put("functions_truncated", iterator.hasNext());
        } finally {
            decompiler.dispose();
        }
        report.put("functions", rows);
        byte[] encoded = new Gson().toJson(report).getBytes(StandardCharsets.UTF_8);
        if (encoded.length > 250000) {
            throw new IllegalStateException("Bounded report byte limit exceeded");
        }
        Files.write(Path.of("/out/report.json"), encoded);
    }
}
