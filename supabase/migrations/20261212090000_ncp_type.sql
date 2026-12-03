-- 클라우드 진단 대상에 네이버 클라우드 플랫폼(NCP, VPC 환경·계정 단위) 추가. 기준표(CA-01~CA-19)와 ISMS-P 대응은 AWS 와 같이 쓴다.
alter type public.os_family add value if not exists 'ncp';
