package dpi.tools;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

/**
 * CLI tool to generate bundled synthetic PCAP samples into a target directory.
 * Usage: java dpi.tools.SampleGenerator [output-dir]
 */
public class SampleGenerator {

    public static void main(String[] args) throws IOException {
        String outDir = args.length > 0 ? args[0] : "src/main/resources/samples";
        File dir = new File(outDir);
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IOException("Failed to create directory: " + outDir);
        }

        dpi.api.SampleGenerator.generateAll();
        for (var entry : dpi.api.SampleGenerator.getSampleList()) {
            String id = entry.get("id");
            byte[] bytes = dpi.api.SampleGenerator.getSampleBytes(id);
            File outFile = new File(dir, id + ".pcap");
            try (FileOutputStream fos = new FileOutputStream(outFile)) {
                fos.write(bytes);
            }
            System.out.println("Generated " + outFile.getPath() + " (" + bytes.length + " bytes)");
        }
    }
}
