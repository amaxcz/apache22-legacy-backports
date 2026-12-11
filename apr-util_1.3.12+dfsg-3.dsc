-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA1

Format: 1.0
Source: apr-util
Binary: libaprutil1, libaprutil1-ldap, libaprutil1-dbd-mysql, libaprutil1-dbd-sqlite3, libaprutil1-dbd-odbc, libaprutil1-dbd-pgsql, libaprutil1-dbd-freetds, libaprutil1-dev, libaprutil1-dbg
Architecture: any
Version: 1.3.12+dfsg-3
Maintainer: Debian Apache Maintainers <debian-apache@lists.debian.org>
Uploaders: Stefan Fritsch <sf@debian.org>, Peter Samuelson <peter@p12n.org>
Homepage: http://apr.apache.org/
Standards-Version: 3.9.2
Vcs-Browser: http://svn.debian.org/wsvn/pkg-apache/trunk/apr-util
Vcs-Svn: svn://svn.debian.org/pkg-apache/trunk/apr-util
Build-Depends: debhelper (>> 6.0.7~), autoconf, autotools-dev, mawk, libldap2-dev, libexpat1-dev, libdb-dev, libpcre3-dev, dpatch (>= 1.11), binutils (>= 2.14.90.0.7), libapr1-dev (>= 1.3.2), libsqlite3-dev, libpq-dev, python, libmysqlclient-dev, freetds-dev, unixodbc-dev, doxygen
Package-List: 
 libaprutil1 deb libs optional
 libaprutil1-dbd-freetds deb libs optional
 libaprutil1-dbd-mysql deb libs optional
 libaprutil1-dbd-odbc deb libs optional
 libaprutil1-dbd-pgsql deb libs optional
 libaprutil1-dbd-sqlite3 deb libs optional
 libaprutil1-dbg deb debug extra
 libaprutil1-dev deb libdevel optional
 libaprutil1-ldap deb libs optional
Checksums-Sha1: 
 00ec6ff0ae3b2c7005c84b7fb574c6fc8199a55b 753970 apr-util_1.3.12+dfsg.orig.tar.gz
 ec844c45d25ea446da871206c3b043bd90132286 25794 apr-util_1.3.12+dfsg-3.diff.gz
Checksums-Sha256: 
 e5f1c3016f57c9b3b86919df4cf5805335c1c00a579eb764a3271bb6754a4382 753970 apr-util_1.3.12+dfsg.orig.tar.gz
 548ca2ed040d9a4a06d8444fa9c30471d67a9794b97e47854dfa179ce79a3bc0 25794 apr-util_1.3.12+dfsg-3.diff.gz
Files: 
 bb242d259ba49fba7c700d4c69fc02b4 753970 apr-util_1.3.12+dfsg.orig.tar.gz
 074b0755bbbd2cee3936e8205caf0c05 25794 apr-util_1.3.12+dfsg-3.diff.gz

-----BEGIN PGP SIGNATURE-----
Version: GnuPG v1.4.11 (GNU/Linux)

iD8DBQFO3784bxelr8HyTqQRArEZAJ9E1VVEp6lCkSppUIdwOmVzW6OaEgCfZcuF
sr1HJyDiJO34Y6j0FvjlfQE=
=LqRk
-----END PGP SIGNATURE-----
