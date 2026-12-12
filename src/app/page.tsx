import { EncryptorTool } from "@/components/encryptor-tool";
import { SelfTestGate } from "@/components/self-test-gate";

export default function Home() {
  return (
    <main className="min-h-screen w-full flex flex-col">
      <SelfTestGate>
        <EncryptorTool />
      </SelfTestGate>
    </main>
  );
}
