-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA1

Format: 3.0 (quilt)
Source: apache2
Binary: apache2.2-common, apache2.2-bin, apache2-mpm-worker, apache2-mpm-prefork, apache2-mpm-event, apache2-mpm-itk, apache2-utils, apache2-suexec, apache2-suexec-custom, apache2, apache2-doc, apache2-prefork-dev, apache2-threaded-dev, apache2-dbg
Architecture: any all
Version: 2.2.22-1ubuntu1.15
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Uploaders: Stefan Fritsch <sf@debian.org>, Steinar H. Gunderson <sesse@debian.org>, Arno Töll <debian@toell.net>
Homepage: http://httpd.apache.org/
Standards-Version: 3.9.2
Vcs-Bzr: http://code.launchpad.net/ubuntu/+source/apache2
Build-Depends: debhelper (>= 8), lsb-release, libaprutil1-dev (>= 1.3.4), libapr1-dev, openssl, libpcre3-dev, mawk, zlib1g-dev, libssl-dev (>= 0.9.8m), sharutils, libcap-dev [linux-any], autoconf, hardening-wrapper
Build-Conflicts: autoconf2.13
Package-List: 
 apache2 deb httpd optional
 apache2-dbg deb debug extra
 apache2-doc deb doc optional
 apache2-mpm-event deb httpd optional
 apache2-mpm-itk deb httpd extra
 apache2-mpm-prefork deb httpd optional
 apache2-mpm-worker deb httpd optional
 apache2-prefork-dev deb httpd extra
 apache2-suexec deb httpd optional
 apache2-suexec-custom deb httpd extra
 apache2-threaded-dev deb httpd extra
 apache2-utils deb httpd optional
 apache2.2-bin deb httpd optional
 apache2.2-common deb httpd optional
Checksums-Sha1: 
 bf3bbfda967ac900348e697f26fe86b25695efe9 7200529 apache2_2.2.22.orig.tar.gz
 a4d17c6266f8970872986e4064a6c93df2df94c2 292052 apache2_2.2.22-1ubuntu1.15.debian.tar.gz
Checksums-Sha256: 
 74c1ffffefe1a502339b004ad6488fbd858eb425a05968cd67c05695dbc0fe7c 7200529 apache2_2.2.22.orig.tar.gz
 1457eec08f4d929a9f1444e29a0cc061fc5002867dcfb75a3b52104c8be5009e 292052 apache2_2.2.22-1ubuntu1.15.debian.tar.gz
Files: 
 d77fa5af23df96a8af68ea8114fa6ce1 7200529 apache2_2.2.22.orig.tar.gz
 2cf0b2d439553f8cae6230a74f0b04c4 292052 apache2_2.2.22-1ubuntu1.15.debian.tar.gz
Original-Maintainer: Debian Apache Maintainers <debian-apache@lists.debian.org>
Original-Vcs-Browser: http://anonscm.debian.org/gitweb/?p=pkg-apache/apache2.git
Original-Vcs-Git: git://git.debian.org/git/pkg-apache/apache2.git

-----BEGIN PGP SIGNATURE-----
Version: GnuPG v1

iQIcBAEBAgAGBQJcrPz6AAoJEEW851uECx9pQfgP/iKgq43TkW0vlrNT9ak2LTgX
EjggDEk/SVMfcoZ/0cjV2mDiNvpvSSFaraMB+wDiC7WX7FOmLXQPqbObj4O5BX2V
vhHxQ0YuIqYSmXo0VvSbDWDntyj1Zo4+yfJX82tUqn5ZwGo8tLLW+OY0qcW4yMLX
D9Fe70xp3CLpD2sK4eFvSKSRrhTnpQxk+a2wwnGOEYugTcO2EpWbd4f0JCBr/1Iu
ONgnCS6dbwfc2XQPe2sTj4ma9tz18yd+vYWf8N7Fxdnptde+bCdM7eP2gLl6UtNd
APyRk88ogNsSO4+KnEpahgfyG7hMOEViiUb13ttnv8psnklVrM1CKbBYqAA+gKDW
Q+xGfASzYcdyub2SmlrRr76fFAsqh4sW7/rMfXwtK2lJmHj55UjkPianlXAL4smx
FqOZoYLyS1oHf19XAizWGjl4HmPMYAHgCVuMllUTkS2hxsGmRbwvQPR6tvd5ZtK6
Q7lHFh3+6gcAIDh+hwoHOOBb3rq1fMi1aZDqAtIkzbZHEGJauONbLWllMdjmjENo
GIMrOudProP5hMy9IzMVNt8ho1gEE0wlDN99rVXCXn+tBDkTgg1RuH4oxXoNcGSe
VdGvb2ndRcCCWp7bVA9ZP+lL4Pyogyy4Tz7CbADE9Ar9w2lFSG8jGiZixf2Jq90o
trUbfXxr+OPg0E0o2F0+
=ZGBm
-----END PGP SIGNATURE-----
