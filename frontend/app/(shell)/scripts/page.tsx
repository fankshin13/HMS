import { Download, FileCode } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { CopyButton } from "@/components/scripts/copy-button";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatBytes } from "@/lib/format";
import { listScriptPackages } from "@/lib/scripts/catalog";

export const metadata: Metadata = { title: "스크립트 센터" };

const DESCRIPTION =
  "OS·DBMS·웹서버별 표준 점검 스크립트를 내려받아 대상 서버에서 실행하고, 결과 파일을 신규 진단 화면에 업로드합니다.";

function CommandLine({ label, command }: { label: string; command: string }) {
  return (
    <div className="flex flex-col gap-1">
      <span className="text-caption text-muted-foreground">{label}</span>
      <div className="flex items-center gap-2">
        <code className="min-w-0 flex-1 overflow-x-auto rounded-md bg-background px-3 py-2 font-mono text-caption whitespace-nowrap">
          {command}
        </code>
        <CopyButton value={command} label={label} />
      </div>
    </div>
  );
}

export default async function ScriptsPage() {
  const membership = await getMembershipWithRole(["owner", "operator"]);
  if (!membership) {
    return (
      <>
        <PageHeader title="표준 진단 스크립트 센터" description={DESCRIPTION} />
        <Forbidden description="스크립트 센터는 워크스페이스 소유자 또는 작업자만 사용할 수 있습니다." />
      </>
    );
  }

  const packages = await listScriptPackages();

  return (
    <>
      <PageHeader title="표준 진단 스크립트 센터" description={DESCRIPTION} />
      {packages.length === 0 ? (
        <EmptyState
          icon={FileCode}
          title="제공되는 공식 스크립트가 없습니다"
          description="관리자에게 문의하세요."
        />
      ) : (
        <div className="flex flex-col gap-6">
          <div className="grid gap-4 xl:grid-cols-2">
            {packages.map((pkg) => (
              <section
                key={pkg.fileName}
                aria-labelledby={`script-${pkg.fileName}`}
                className="flex min-w-0 flex-col gap-4 rounded-md border border-border bg-card p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex min-w-0 flex-col gap-1">
                    <h2 id={`script-${pkg.fileName}`} className="text-h3">
                      {pkg.title}
                    </h2>
                    <p className="text-caption text-muted-foreground">
                      {pkg.supported} · 버전 {pkg.version} ·{" "}
                      {formatBytes(pkg.sizeBytes)}
                    </p>
                    {pkg.notice && (
                      <p className="text-caption font-medium text-status-warning">
                        {pkg.notice}
                      </p>
                    )}
                  </div>
                  <a href={pkg.href} download className={buttonStyles.primary}>
                    <Download aria-hidden="true" className="size-4" />
                    {pkg.fileName} 다운로드
                  </a>
                </div>
                <CommandLine label="SHA-256 체크섬" command={pkg.sha256} />
                {pkg.steps.map((step) => (
                  <CommandLine
                    key={step.label}
                    label={step.label}
                    command={step.command}
                  />
                ))}
              </section>
            ))}
          </div>

          <section
            aria-labelledby="guide-title"
            className="flex flex-col gap-2"
          >
            <h2 id="guide-title" className="text-h3">
              실행 안내
            </h2>
            <ol className="flex list-decimal flex-col gap-1 pl-5 text-body text-muted-foreground">
              <li>내려받은 파일의 체크섬이 위 값과 같은지 먼저 확인하세요.</li>
              <li>
                스크립트는 설정을 바꾸지 않고 점검 근거만 수집합니다. 비밀번호
                해시 등 비밀 값은 모으지 않습니다.
              </li>
              <li>
                실행한 폴더에 &lt;호스트명&gt;_&lt;OS&gt;_&lt;일시&gt;.txt 결과
                파일이 만들어집니다.
              </li>
              <li>
                여러 서버의 결과는 하나의 .zip 으로 묶어{" "}
                <Link
                  href="/assessments/new"
                  className="text-primary underline underline-offset-4"
                >
                  신규 진단
                </Link>{" "}
                화면에 한 번에 올릴 수 있습니다(최대 50MB).
              </li>
              <li>
                사용자 PC 점검 스크립트는 PC 마다 사용자가 로그온한 상태에서
                실행합니다. 화면보호기·자동 실행·인터넷 옵션은 로그온한 사용자
                설정을 읽기 때문입니다.
              </li>
            </ol>
          </section>

          <section
            aria-labelledby="network-title"
            className="flex flex-col gap-2"
          >
            <h2 id="network-title" className="text-h3">
              네트워크 장비(Cisco IOS)
            </h2>
            <p className="text-body text-muted-foreground">
              장비에는 스크립트를 설치하지 않습니다. 관리 PC 의 터미널(SSH)에서
              아래 명령 결과를 장비마다 텍스트 파일로 저장해 그대로 올리세요.
            </p>
            <pre className="overflow-x-auto rounded-md border border-border bg-background p-3 font-mono text-caption whitespace-pre">
              {"terminal length 0\nshow version\nshow running-config"}
            </pre>
            <ul className="flex list-disc flex-col gap-1 pl-5 text-body text-muted-foreground">
              <li>
                업로드 화면이 비밀번호·키·SNMP Community 값을 브라우저에서 항상
                가린 뒤 전송합니다(Community 는 길이·문자 종류만 남김).
              </li>
              <li>
                설정 끝의 &apos;end&apos; 줄까지 저장되어야 합니다. 잘린 파일은
                격리됩니다.
              </li>
              <li>
                경계 라우터 전용 항목(스푸핑 방지·DDoS)은 내부 스위치면 결과
                화면에서 해당없음으로 판정을 변경하세요.
              </li>
            </ul>
          </section>

          <section
            aria-labelledby="firewall-title"
            className="flex flex-col gap-2"
          >
            <h2 id="firewall-title" className="text-h3">
              보안 장비(FortiGate·Palo Alto 방화벽)
            </h2>
            <p className="text-body text-muted-foreground">
              장비에는 스크립트를 설치하지 않습니다. 관리 화면에서 설정 파일을
              내려받아 그대로 올리세요(여러 대는 .zip 으로 묶어 한 번에).
            </p>
            <ul className="flex list-disc flex-col gap-1 pl-5 text-body text-muted-foreground">
              <li>
                FortiGate: 관리자 메뉴 → 설정 → 백업(.conf), 또는 CLI{" "}
                <code className="font-mono">show full-configuration</code> 결과
                저장
              </li>
              <li>
                Palo Alto: Device → Setup → Operations → &quot;Export named
                configuration snapshot&quot;(running-config.xml)
              </li>
              <li>
                업로드 화면이 비밀번호·키·인증서 개인키·SNMP Community 값을
                브라우저에서 항상 가린 뒤 전송합니다. FortiGate 설정 백업은
                암호화하지 않은 상태로 내려받아야 합니다.
              </li>
              <li>
                미사용 계정·패치·정책 백업·이상징후 모니터링 등 설정만으로 알 수
                없는 항목은 &quot;수동 확인&quot;으로 표시되며, 담당자 확인 후
                판정을 변경해 확정합니다.
              </li>
            </ul>
          </section>

          <section aria-labelledby="aws-title" className="flex flex-col gap-2">
            <h2 id="aws-title" className="text-h3">
              클라우드(AWS·Azure·NCP·OCI)
            </h2>
            <p className="text-body text-muted-foreground">
              서버에 설치하지 않습니다. 점검할 AWS 계정의 CloudShell 에 위
              &quot;AWS 클라우드 점검 스크립트&quot;를 올려 실행하고, 만들어진
              결과 파일을 내려받아 업로드하세요. 계정마다 한 번씩 실행합니다.
            </p>
            <ul className="flex list-disc flex-col gap-1 pl-5 text-body text-muted-foreground">
              <li>
                실행하는 IAM 사용자·역할에 AWS 관리형 정책{" "}
                <code className="font-mono">SecurityAudit</code>(조회 전용)이
                있어야 합니다. 권한이 모자라 실패한 조회는 해당 항목이 취약(수동
                확인)으로 표시됩니다.
              </li>
              <li>
                활성화된 모든 리전을 점검하므로 몇 분 걸릴 수 있습니다. 쓰는
                리전만 점검하려면 리전을 쉼표로 이어 인자로 주세요.
              </li>
              <li>
                IAM 사용자 이름은 업로드 화면이 가린 뒤 전송합니다. 액세스 키
                값·비밀번호·IP 주소는 수집하지 않습니다.
              </li>
              <li>
                Azure 는 구독마다 Cloud Shell(Bash)에서 &quot;Azure 클라우드
                점검 스크립트&quot;를 실행합니다. 구독의{" "}
                <code className="font-mono">Reader</code>·
                <code className="font-mono">Security Reader</code> 역할이
                필요하고, Entra ID 로그인 기록·조건부 액세스는 전역 읽기
                권한자일 때 더 정확하게 판정됩니다.
              </li>
              <li>
                NCP 는 Python 3.8 이상이 있는 PC·서버에서 &quot;NCP 클라우드
                점검 스크립트&quot;를 실행하고, 조회 전용 서브 계정의 인증키를
                입력합니다. 키는 화면에만 입력하고 파일·로그에 남지 않습니다. DB
                감사 로그·로그 보관 기간·보안 모니터링은 API 로 확인할 수 없어
                수동 확인으로 표시됩니다.
              </li>
              <li>
                OCI 는 OCI Cloud Shell 에 &quot;OCI 클라우드 점검
                스크립트&quot;를 올려 실행합니다. 로그인한 사용자 권한으로
                테넌시 전체와 구독한 모든 리전을 조회하므로, 테넌시에
                inspect·read all-resources 권한이 있는 점검용 그룹 사용자로
                실행합니다.
              </li>
            </ul>
          </section>
        </div>
      )}
    </>
  );
}
