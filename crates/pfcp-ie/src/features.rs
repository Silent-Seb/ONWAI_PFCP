//! UP Function Features (clause 8.2.25) and CP Function Features (clause 8.2.58): the bitmasks exchanged in the PFCP Association
//! procedures. The bit lists are the rows of Tables 8.2.25-1 and 8.2.58-1 (Rel-20); the test `tests/features_vs_model.rs` compares them
//! with `specs/model/features.json`, so a new row in a later release makes that test fail until the list here is extended.
//!
//! A peer of an older release sends fewer octets: bits in octets that are not there are "not supported" ([`Bitmap`](crate::Bitmap)
//! reads them as 0). Bits of later releases that we do not name are kept and sent back unchanged.

use crate::bitmap::bitmap_ie;

bitmap_ie! {
    /// The features supported by the UP function. Set by the UP function in the PFCP Association Setup Request/Response and Update Request.
    UpFunctionFeatures, type 43, "UP Function Features", min 1;
    /// 5/1. Interfaces: Sxa, N4.
    BUCP = (5, 1);
    /// 5/2. Interfaces: Sxa.
    DDND = (5, 2);
    /// 5/3. Interfaces: Sxa, N4.
    DLBD = (5, 3);
    /// 5/4. Interfaces: Sxb, Sxc, N4.
    TRST = (5, 4);
    /// 5/5. Interfaces: Sxa, Sxb, N4.
    FTUP = (5, 5);
    /// 5/6. Interfaces: Sxb, Sxc, N4.
    PFDM = (5, 6);
    /// 5/7. Interfaces: Sxb, Sxc, N4.
    HEEU = (5, 7);
    /// 5/8. Interfaces: Sxb, Sxc, N4.
    TREU = (5, 8);
    /// 6/1. Interfaces: Sxa, Sxb, N4.
    EMPU = (6, 1);
    /// 6/2. Interfaces: Sxa, Sxb, Sxc, N4, N4mb.
    PDIU = (6, 2);
    /// 6/3. Interfaces: Sxb, Sxc, N4.
    UDBC = (6, 3);
    /// 6/4. Interfaces: Sxb, Sxc, N4.
    QUOAC = (6, 4);
    /// 6/5. Interfaces: Sxa, Sxb, Sxc, N4.
    TRACE = (6, 5);
    /// 6/6. Interfaces: Sxb, N4.
    FRRT = (6, 6);
    /// 6/7. Interfaces: Sxb, N4.
    PFDE = (6, 7);
    /// 6/8. Interfaces: Sxa, Sxb, Sxc, N4.
    EPFAR = (6, 8);
    /// 7/1. Interfaces: Sxb, Sxc, N4.
    DPDRA = (7, 1);
    /// 7/2. Interfaces: Sxa, Sxb, Sxc, N4.
    ADPDP = (7, 2);
    /// 7/3. Interfaces: Sxb, N4.
    UEIP = (7, 3);
    /// 7/4. Interfaces: N4, N4mb.
    SSET = (7, 4);
    /// 7/5. Interfaces: Sxa, Sxb, Sxc, N4.
    MNOP = (7, 5);
    /// 7/6. Interfaces: N4.
    MTE = (7, 6);
    /// 7/7. Interfaces: Sxa, Sxb, Sxc, N4, N4mb.
    BUNDL = (7, 7);
    /// 7/8. Interfaces: N4.
    GCOM = (7, 8);
    /// 8/1. Interfaces: N4, N4mb.
    MPAS = (8, 1);
    /// 8/2. Interfaces: N4.
    RTTL = (8, 2);
    /// 8/3. Interfaces: Sxb, N4.
    VTIME = (8, 3);
    /// 8/4. Interfaces: Sxa, Sxb, Sxc, N4.
    NORP = (8, 4);
    /// 8/5. Interfaces: N4.
    IPTV = (8, 5);
    /// 8/6. Interfaces: N4.
    IP6PL = (8, 6);
    /// 8/7. Interfaces: N4.
    TSN = (8, 7);
    /// 8/8. Interfaces: N4.
    MPTCP = (8, 8);
    /// 9/1. Interfaces: N4.
    ATSSS_LL = (9, 1);
    /// 9/2. Interfaces: N4.
    QFQM = (9, 2);
    /// 9/3. Interfaces: N4.
    GPQM = (9, 3);
    /// 9/4. Interfaces: Sxa.
    MT_EDT = (9, 4);
    /// 9/5. Interfaces: Sxb, N4.
    CIOT = (9, 5);
    /// 9/6. Interfaces: N4.
    ETHAR = (9, 6);
    /// 9/7. Interfaces: N4.
    DDDS = (9, 7);
    /// 9/8. Interfaces: Sxb, N4.
    RDS = (9, 8);
    /// 10/1. Interfaces: N4.
    RTTWP = (10, 1);
    /// 10/2. Interfaces: Sxb, Sxc, N4.
    QUASF = (10, 2);
    /// 10/3. Interfaces: Sxa, Sxb, N4.
    NSPOC = (10, 3);
    /// 10/4. Interfaces: Sxb, N4.
    L2TP = (10, 4);
    /// 10/5. Interfaces: N4.
    UPBER = (10, 5);
    /// 10/6. Interfaces: Sxb, N4.
    RESPS = (10, 6);
    /// 10/7. Interfaces: N4.
    IPREP = (10, 7);
    /// 10/8. Interfaces: N4.
    DNSTS = (10, 8);
    /// 11/1. Interfaces: N4.
    DRQOS = (11, 1);
    /// 11/2. Interfaces: N4.
    MBSN4 = (11, 2);
    /// 11/3. Interfaces: N4, N4mb.
    PSUPRM = (11, 3);
    /// 11/4. Interfaces: N4.
    EPPPI = (11, 4);
    /// 11/5. Interfaces: Sxb, N4.
    RATP = (11, 5);
    /// 11/6. Interfaces: N4.
    UPIDP = (11, 6);
    /// 11/7. Interfaces: N4.
    AFSFC = (11, 7);
    /// 11/8. Interfaces: N4.
    MPQUIC_UDP = (11, 8);
    /// 12/1. Interfaces: N4.
    REDSM = (12, 1);
    /// 12/2. Interfaces: Sxa, N4.
    DBDM = (12, 2);
    /// 12/3. Interfaces: N4.
    TSCTS = (12, 3);
    /// 12/4. Interfaces: N4.
    DRTSC = (12, 4);
    /// 12/5. Interfaces: N4.
    N6JEDB = (12, 5);
    /// 12/6. Interfaces: N4.
    QMCON = (12, 6);
    /// 12/7. Interfaces: N4.
    DETNET = (12, 7);
    /// 12/8. Interfaces: N4.
    EML4S = (12, 8);
    /// 13/1. Interfaces: N4.
    PDUSM = (13, 1);
    /// 13/2. Interfaces: N4.
    CN_TL = (13, 2);
    /// 13/3. Interfaces: N4.
    QMDRM = (13, 3);
    /// 13/4. Interfaces: N4.
    EDBNC = (13, 4);
    /// 13/5. Interfaces: N4.
    MT_SDT = (13, 5);
    /// 13/6. Interfaces: N4.
    UPSBIES = (13, 6);
    /// 13/7. Interfaces: N4.
    UMN6IP = (13, 7);
    /// 13/8. Interfaces: N4.
    UN6TU = (13, 8);
    /// 14/1. Interfaces: N4mb.
    MBSCH = (14, 1);
    /// 14/2. Interfaces: N4.
    UN6DM = (14, 2);
    /// 14/3. Interfaces: N4.
    NATPUB = (14, 3);
    /// 14/4. Interfaces: N4.
    USHPH = (14, 4);
    /// 14/5. Interfaces: N4.
    MPQUIC_IP = (14, 5);
    /// 14/6. Interfaces: N4.
    MPQUIC_E = (14, 6);
    /// 14/7. Interfaces: N4.
    DYNTR = (14, 7);
    /// 14/8. Interfaces: N4.
    MUXMF = (14, 8);
    /// 15/1. Interfaces: N4.
    CONUDP = (15, 1);
    /// 15/2. Interfaces: N4.
    MOQ = (15, 2);
    /// 15/3. Interfaces: N4.
    ULM = (15, 3);
    /// 15/4. Interfaces: N4.
    PSITLM = (15, 4);
    /// 15/5. Interfaces: N4.
    UDPOPT = (15, 5);
    /// 15/6. Interfaces: N4.
    QMABR = (15, 6);
    /// 15/7. Interfaces: N4, Sxb, Sxc.
    PAPFD = (15, 7);
    /// 15/8. Interfaces: N4.
    NLMAT = (15, 8);
    /// 16/1. Interfaces: Sxb.
    UHRR = (16, 1);
    /// 16/2. Interfaces: N4.
    SCONE = (16, 2);
}

bitmap_ie! {
    /// The features supported by the CP function that matter to the UP function.
    CpFunctionFeatures, type 89, "CP Function Features", min 1;
    /// 5/1. Interfaces: Sxa, Sxb, Sxc, N4, N4mb.
    LOAD = (5, 1);
    /// 5/2. Interfaces: Sxa, Sxb, Sxc, N4, N4mb.
    OVRL = (5, 2);
    /// 5/3. Interfaces: Sxa, Sxb, Sxc, N4.
    EPFAR = (5, 3);
    /// 5/4. Interfaces: N4, N4mb.
    SSET = (5, 4);
    /// 5/5. Interfaces: Sxa, Sxb, Sxc, N4, N4mb.
    BUNDL = (5, 5);
    /// 5/6. Interfaces: N4, N4mb.
    MPAS = (5, 6);
    /// 5/7. Interfaces: Sxb, N4.
    ARDR = (5, 7);
    /// 5/8. Interfaces: Sxb, N4.
    UIAUR = (5, 8);
    /// 6/1. Interfaces: Sxb, Sxc, N4, N4mb.
    PSUCC = (6, 1);
    /// 6/2. Interfaces: Sxa, Sxb, N4, N4mb.
    RPGUR = (6, 2);
    /// 6/3. Interfaces: N4, Sxb, Sxc.
    PAPFD = (6, 3);
}
