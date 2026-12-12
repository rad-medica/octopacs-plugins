//! De-identification of one DICOM instance, modelled on PS3.15 Annex E (Basic Application Level Confidentiality
//! Profile, with dates and patient characteristics retained). It is NOT a conformance claim: [`REMOVE`] was written by
//! hand and has not been diffed against Table E.1-1. To make up for an incomplete list, whole classes go:
//!
//! * every private element, curves (50xx) and overlays (60xx);
//! * every person name (VR PN) and every free-text element (VR LT, ST, UT), whatever its tag;
//! * the identifying elements in [`REMOVE`].
//!
//! The type 2 identifiers in [`EMPTY`] are emptied and patient name and ID become a pseudonym. Every UID that is not
//! defined by the DICOM standard (study, series, instance, frame of reference, references to other instances) is
//! replaced with a `2.25.` UID derived from the old one and a per-download secret, so references inside the ZIP stay
//! consistent and nothing links back to the source. Sequences are walked.
//!
//! What it cannot do: text burned into the pixels, and the content of structured reports and encapsulated documents.
//! Instances of those kinds are left out (see [`excluded`]).

use anyhow::{anyhow, Result};
use dicom_core::header::Header;
use dicom_core::value::{DataSetSequence, Value};
use dicom_core::{DataElement, PrimitiveValue, Tag, VR};
use dicom_dictionary_std::tags;
use dicom_object::{FileMetaTableBuilder, InMemDicomObject};
use sha2::{Digest, Sha256};

pub const METHOD: &str = "RustPACS anonymizer, after PS3.15 Annex E; dates and patient characteristics retained";

/// Removed wherever they appear, at any depth.
const REMOVE: &[Tag] = &[
    Tag(0x0008, 0x0055), // Station AE Title
    Tag(0x0008, 0x0080), // Institution Name
    Tag(0x0008, 0x0081), // Institution Address
    Tag(0x0008, 0x0082), // Institution Code Sequence
    Tag(0x0008, 0x0092), // Referring Physician's Address
    Tag(0x0008, 0x0094), // Referring Physician's Telephone Numbers
    Tag(0x0008, 0x0096), // Referring Physician Identification Sequence
    Tag(0x0008, 0x009D), // Consulting Physician Identification Sequence
    Tag(0x0008, 0x0201), // Timezone Offset From UTC
    Tag(0x0008, 0x1010), // Station Name
    Tag(0x0008, 0x1030), // Study Description
    Tag(0x0008, 0x103E), // Series Description
    Tag(0x0008, 0x1040), // Institutional Department Name
    Tag(0x0008, 0x1048), // Physician(s) of Record
    Tag(0x0008, 0x1049), // Physician(s) of Record Identification Sequence
    Tag(0x0008, 0x1050), // Performing Physician's Name
    Tag(0x0008, 0x1052), // Performing Physician Identification Sequence
    Tag(0x0008, 0x1060), // Name of Physician(s) Reading Study
    Tag(0x0008, 0x1062), // Physician(s) Reading Study Identification Sequence
    Tag(0x0008, 0x1070), // Operators' Name
    Tag(0x0008, 0x1072), // Operator Identification Sequence
    Tag(0x0008, 0x1080), // Admitting Diagnoses Description
    Tag(0x0008, 0x1084), // Admitting Diagnoses Code Sequence
    Tag(0x0008, 0x1120), // Referenced Patient Sequence
    Tag(0x0008, 0x2111), // Derivation Description
    Tag(0x0008, 0x4000), // Identifying Comments
    Tag(0x0010, 0x0021), // Issuer of Patient ID
    Tag(0x0010, 0x0032), // Patient's Birth Time
    Tag(0x0010, 0x0050), // Patient's Insurance Plan Code Sequence
    Tag(0x0010, 0x0101), // Patient's Primary Language Code Sequence
    Tag(0x0010, 0x1000), // Other Patient IDs
    Tag(0x0010, 0x1001), // Other Patient Names
    Tag(0x0010, 0x1002), // Other Patient IDs Sequence
    Tag(0x0010, 0x1005), // Patient's Birth Name
    Tag(0x0010, 0x1040), // Patient's Address
    Tag(0x0010, 0x1050), // Insurance Plan Identification
    Tag(0x0010, 0x1060), // Patient's Mother's Birth Name
    Tag(0x0010, 0x1080), // Military Rank
    Tag(0x0010, 0x1081), // Branch of Service
    Tag(0x0010, 0x1090), // Medical Record Locator
    Tag(0x0010, 0x1100), // Referenced Patient Photo Sequence
    Tag(0x0010, 0x2000), // Medical Alerts
    Tag(0x0010, 0x2110), // Allergies
    Tag(0x0010, 0x2150), // Country of Residence
    Tag(0x0010, 0x2152), // Region of Residence
    Tag(0x0010, 0x2154), // Patient's Telephone Numbers
    Tag(0x0010, 0x2160), // Ethnic Group
    Tag(0x0010, 0x2180), // Occupation
    Tag(0x0010, 0x21A0), // Smoking Status
    Tag(0x0010, 0x21B0), // Additional Patient History
    Tag(0x0010, 0x21C0), // Pregnancy Status
    Tag(0x0010, 0x21D0), // Last Menstrual Date
    Tag(0x0010, 0x21F0), // Patient's Religious Preference
    Tag(0x0010, 0x2297), // Responsible Person
    Tag(0x0010, 0x2299), // Responsible Organization
    Tag(0x0010, 0x4000), // Patient Comments
    Tag(0x0018, 0x1000), // Device Serial Number
    Tag(0x0018, 0x1004), // Plate ID
    Tag(0x0018, 0x1005), // Generator ID
    Tag(0x0018, 0x1007), // Cassette ID
    Tag(0x0018, 0x1008), // Gantry ID
    Tag(0x0018, 0x1030), // Protocol Name
    Tag(0x0018, 0x1400), // Acquisition Device Processing Description
    Tag(0x0018, 0x4000), // Acquisition Comments
    Tag(0x0018, 0x700A), // Detector ID
    Tag(0x0018, 0x9424), // Acquisition Protocol Description
    Tag(0x0020, 0x3401), // Modifying Device ID
    Tag(0x0020, 0x3404), // Modifying Device Manufacturer
    Tag(0x0020, 0x3406), // Modified Image Description
    Tag(0x0020, 0x4000), // Image Comments
    Tag(0x0032, 0x0012), // Study ID Issuer
    Tag(0x0032, 0x1020), // Scheduled Study Location
    Tag(0x0032, 0x1021), // Scheduled Study Location AE Title
    Tag(0x0032, 0x1030), // Reason for Study
    Tag(0x0032, 0x1032), // Requesting Physician
    Tag(0x0032, 0x1033), // Requesting Service
    Tag(0x0032, 0x1060), // Requested Procedure Description
    Tag(0x0032, 0x4000), // Study Comments
    Tag(0x0038, 0x0010), // Admission ID
    Tag(0x0038, 0x0011), // Issuer of Admission ID
    Tag(0x0038, 0x0004), // Referenced Patient Alias Sequence
    Tag(0x0038, 0x001E), // Scheduled Patient Institution Residence
    Tag(0x0038, 0x0040), // Discharge Diagnosis Description
    Tag(0x0038, 0x0050), // Special Needs
    Tag(0x0038, 0x0060), // Service Episode ID
    Tag(0x0038, 0x0061), // Issuer of Service Episode ID
    Tag(0x0038, 0x0062), // Service Episode Description
    Tag(0x0038, 0x0300), // Current Patient Location
    Tag(0x0038, 0x0400), // Patient's Institution Residence
    Tag(0x0038, 0x0500), // Patient State
    Tag(0x0038, 0x4000), // Visit Comments
    Tag(0x0040, 0x0001), // Scheduled Station AE Title
    Tag(0x0040, 0x0006), // Scheduled Performing Physician's Name
    Tag(0x0040, 0x0007), // Scheduled Procedure Step Description
    Tag(0x0040, 0x0009), // Scheduled Procedure Step ID
    Tag(0x0040, 0x000B), // Scheduled Performing Physician Identification Sequence
    Tag(0x0040, 0x0010), // Scheduled Station Name
    Tag(0x0040, 0x0011), // Scheduled Procedure Step Location
    Tag(0x0040, 0x0012), // Pre-Medication
    Tag(0x0040, 0x0241), // Performed Station AE Title
    Tag(0x0040, 0x0242), // Performed Station Name
    Tag(0x0040, 0x0243), // Performed Location
    Tag(0x0040, 0x0253), // Performed Procedure Step ID
    Tag(0x0040, 0x0254), // Performed Procedure Step Description
    Tag(0x0040, 0x0275), // Request Attributes Sequence
    Tag(0x0040, 0x0280), // Comments on the Performed Procedure Step
    Tag(0x0040, 0x1001), // Requested Procedure ID
    Tag(0x0040, 0x1004), // Patient Transport Arrangements
    Tag(0x0040, 0x1005), // Requested Procedure Location
    Tag(0x0040, 0x1010), // Names of Intended Recipients of Results
    Tag(0x0040, 0x1101), // Person Identification Code Sequence
    Tag(0x0040, 0x1102), // Person's Address
    Tag(0x0040, 0x1103), // Person's Telephone Numbers
    Tag(0x0040, 0x1400), // Requested Procedure Comments
    Tag(0x0040, 0x2001), // Reason for the Imaging Service Request
    Tag(0x0040, 0x2008), // Order Entered By
    Tag(0x0040, 0x2009), // Order Enterer's Location
    Tag(0x0040, 0x2010), // Order Callback Phone Number
    Tag(0x0040, 0x2016), // Placer Order Number / Imaging Service Request
    Tag(0x0040, 0x2017), // Filler Order Number / Imaging Service Request
    Tag(0x0040, 0x2400), // Imaging Service Request Comments
    Tag(0x0040, 0x3001), // Confidentiality Constraint on Patient Data Description
    Tag(0x0040, 0xA027), // Verifying Organization
    Tag(0x0040, 0xA073), // Verifying Observer Sequence
    Tag(0x0040, 0xA075), // Verifying Observer Name
    Tag(0x0040, 0xA078), // Author Observer Sequence
    Tag(0x0040, 0xA07A), // Participant Sequence
    Tag(0x0040, 0xA07C), // Custodial Organization Sequence
    Tag(0x0040, 0xA088), // Verifying Observer Identification Code Sequence
    Tag(0x0040, 0xA123), // Person Name
    Tag(0x0040, 0xA730), // Content Sequence
    Tag(0x0070, 0x0001), // Graphic Annotation Sequence
    Tag(0x0070, 0x0084), // Content Creator's Name
    Tag(0x0070, 0x0086), // Content Creator's Identification Code Sequence
    Tag(0x0088, 0x0200), // Icon Image Sequence
    Tag(0x2030, 0x0020), // Text String
    Tag(0x4008, 0x0114), // Physician Approving Interpretation
    Tag(0x4008, 0x0119), // Distribution Name
    Tag(0x4008, 0x011A), // Distribution Address
    Tag(0x0400, 0x0561), // Original Attributes Sequence
    Tag(0xFFFA, 0xFFFA), // Digital Signatures Sequence
];

/// Type 2 in most IODs: kept, with no value.
const EMPTY: &[(Tag, VR)] = &[
    (tags::ACCESSION_NUMBER, VR::SH),
    (tags::REFERRING_PHYSICIAN_NAME, VR::PN),
    (tags::PATIENT_BIRTH_DATE, VR::DA),
    (tags::STUDY_ID, VR::SH),
];

/// SOP classes whose content is free text or a document: not safely de-identifiable, so left out of the ZIP.
pub fn excluded(sop_class: &str) -> bool {
    sop_class.starts_with("1.2.840.10008.5.1.4.1.1.88.") // structured reports, key object selection
        || sop_class.starts_with("1.2.840.10008.5.1.4.1.1.104.") // encapsulated PDF, CDA, STL...
        || sop_class == "1.2.840.10008.5.1.4.1.1.11.1" // grayscale softcopy presentation state (free-text annotations)
}

fn digest(secret: &str, value: &str) -> [u8; 32] {
    Sha256::new().chain_update(secret.as_bytes()).chain_update([0]).chain_update(value.as_bytes()).finalize().into()
}

/// A new UID for `old`: stable within one download, unlinkable without the secret. Standard UIDs are kept.
pub fn remap_uid(secret: &str, old: &str) -> String {
    let old = old.trim_end_matches(['\0', ' ']);
    if old.is_empty() || old.starts_with("1.2.840.10008.") {
        return old.to_string();
    }
    let d = digest(secret, old);
    format!("2.25.{}", u128::from_be_bytes(d[..16].try_into().expect("16 bytes")))
}

pub fn pseudonym(secret: &str, patient_id: &str) -> String {
    let d = digest(secret, patient_id);
    format!("ANON-{:02X}{:02X}{:02X}{:02X}", d[0], d[1], d[2], d[3])
}

fn gone(tag: Tag) -> bool {
    tag.group() % 2 == 1 // private
        || (0x5000..=0x50FF).contains(&tag.group()) // curves
        || (0x6000..=0x60FF).contains(&tag.group()) // overlays: may carry burned-in text
        || REMOVE.contains(&tag)
        || tag == tags::PATIENT_IDENTITY_REMOVED
        || tag == tags::DEIDENTIFICATION_METHOD
}

fn clean(obj: &InMemDicomObject, secret: &str, pseudo: &str) -> InMemDicomObject {
    let mut out = InMemDicomObject::new_empty();
    for e in obj.iter() {
        let tag = e.tag();
        // Names and free text go whatever their tag: the list above cannot be trusted to be complete.
        let unlisted_identity = matches!(e.vr(), VR::PN | VR::LT | VR::ST | VR::UT) && tag != tags::PATIENT_NAME && !EMPTY.iter().any(|(t, _)| *t == tag);
        if gone(tag) || unlisted_identity {
            continue;
        }
        if let Some((_, vr)) = EMPTY.iter().find(|(t, _)| *t == tag) {
            out.put(DataElement::new(tag, *vr, PrimitiveValue::Empty));
        } else if tag == tags::PATIENT_NAME {
            out.put(DataElement::new(tag, VR::PN, PrimitiveValue::from(pseudo)));
        } else if tag == tags::PATIENT_ID {
            out.put(DataElement::new(tag, VR::LO, PrimitiveValue::from(pseudo)));
        } else if let Value::Sequence(seq) = e.value() {
            let items: Vec<InMemDicomObject> = seq.items().iter().map(|i| clean(i, secret, pseudo)).collect();
            out.put(DataElement::new(tag, VR::SQ, DataSetSequence::from(items)));
        } else if e.vr() == VR::UI {
            let uids: Vec<String> = e.to_multi_str().map(|v| v.iter().map(|u| remap_uid(secret, u)).collect()).unwrap_or_default();
            out.put(DataElement::new(tag, VR::UI, PrimitiveValue::from(uids.join("\\"))));
        } else {
            out.put(e.clone());
        }
    }
    out
}

/// De-identify one Part 10 instance. `None`: the instance is of a kind that is left out.
pub fn deidentify(bytes: &[u8], secret: &str) -> Result<Option<Vec<u8>>> {
    let file = dicom_object::from_reader(bytes).map_err(|e| anyhow!("not a readable DICOM file: {e}"))?;
    let meta = file.meta();
    let sop_class = meta.media_storage_sop_class_uid().to_string();
    let text = |tag: Tag| file.element(tag).ok().and_then(|e| e.to_str().ok()).map(|s| s.trim().to_string()).unwrap_or_default();
    if excluded(&sop_class) || text(tags::BURNED_IN_ANNOTATION).eq_ignore_ascii_case("YES") {
        return Ok(None);
    }
    let ts = meta.transfer_syntax().to_string();
    let new_sop = remap_uid(secret, meta.media_storage_sop_instance_uid());
    let pseudo = pseudonym(secret, &text(tags::PATIENT_ID));
    let mut out = clean(&file, secret, &pseudo);
    out.put(DataElement::new(tags::PATIENT_IDENTITY_REMOVED, VR::CS, PrimitiveValue::from("YES")));
    out.put(DataElement::new(tags::DEIDENTIFICATION_METHOD, VR::LO, PrimitiveValue::from(METHOD)));
    let file = out
        .with_meta(FileMetaTableBuilder::new().transfer_syntax(ts.trim_end_matches('\0')).media_storage_sop_class_uid(sop_class.trim_end_matches('\0')).media_storage_sop_instance_uid(new_sop))
        .map_err(|e| anyhow!("file meta: {e}"))?;
    let mut buf = Vec::new();
    file.write_all(&mut buf).map_err(|e| anyhow!("encoding: {e}"))?;
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CT: &str = "1.2.840.10008.5.1.4.1.1.2";

    fn sample(sop_class: &str) -> Vec<u8> {
        let mut o = InMemDicomObject::new_empty();
        let mut put = |t: Tag, vr: VR, v: &str| {
            o.put(DataElement::new(t, vr, PrimitiveValue::from(v)));
        };
        put(tags::SOP_CLASS_UID, VR::UI, sop_class);
        put(tags::SOP_INSTANCE_UID, VR::UI, "1.2.3.4.5");
        put(tags::STUDY_INSTANCE_UID, VR::UI, "1.2.3.4");
        put(tags::SERIES_INSTANCE_UID, VR::UI, "1.2.3.4.1");
        put(tags::PATIENT_NAME, VR::PN, "PEREZ^JUAN");
        put(tags::PATIENT_ID, VR::LO, "12345678-9");
        put(tags::PATIENT_BIRTH_DATE, VR::DA, "19700101");
        put(tags::PATIENT_SEX, VR::CS, "M");
        put(tags::STUDY_DATE, VR::DA, "20260601");
        put(tags::ACCESSION_NUMBER, VR::SH, "ACC77");
        put(tags::REFERRING_PHYSICIAN_NAME, VR::PN, "SOTO^ANA");
        put(tags::INSTITUTION_NAME, VR::LO, "Hospital Central");
        put(tags::STUDY_DESCRIPTION, VR::LO, "TAC de PEREZ JUAN");
        put(Tag(0x0008, 0x009C), VR::PN, "CONSULTA^DR"); // not in REMOVE: caught by its VR
        put(Tag(0x0020, 0x9158), VR::LT, "nota libre sobre PEREZ"); // idem
        put(Tag(0x0009, 0x0010), VR::LO, "VENDOR");
        put(Tag(0x0009, 0x1001), VR::LO, "PEREZ private");
        let mut item = InMemDicomObject::new_empty();
        item.put(DataElement::new(tags::REFERENCED_SOP_CLASS_UID, VR::UI, PrimitiveValue::from(CT)));
        item.put(DataElement::new(tags::REFERENCED_SOP_INSTANCE_UID, VR::UI, PrimitiveValue::from("1.2.3.4.5")));
        item.put(DataElement::new(tags::OPERATORS_NAME, VR::PN, PrimitiveValue::from("SOTO^ANA")));
        o.put(DataElement::new(tags::REFERENCED_IMAGE_SEQUENCE, VR::SQ, DataSetSequence::from(vec![item])));
        let file = o.with_meta(FileMetaTableBuilder::new().transfer_syntax("1.2.840.10008.1.2.1").media_storage_sop_class_uid(sop_class).media_storage_sop_instance_uid("1.2.3.4.5")).unwrap();
        let mut buf = Vec::new();
        file.write_all(&mut buf).unwrap();
        buf
    }

    #[test]
    fn output_reparses_with_no_identity_and_consistent_uids() {
        let out = deidentify(&sample(CT), "s3cret").unwrap().expect("a CT is kept");
        for needle in ["PEREZ", "12345678", "Hospital", "SOTO", "ACC77", "19700101", "VENDOR", "CONSULTA", "nota libre"] {
            assert!(!out.windows(needle.len()).any(|w| w == needle.as_bytes()), "{needle} survived");
        }
        let f = dicom_object::from_reader(&out[..]).unwrap();
        let s = |t: Tag| f.element(t).unwrap().to_str().unwrap().trim_end_matches('\0').to_string();
        let new_sop = s(tags::SOP_INSTANCE_UID);
        assert!(new_sop.starts_with("2.25.") && new_sop.len() <= 64 && new_sop != "1.2.3.4.5");
        assert_eq!(f.meta().media_storage_sop_instance_uid().trim_end_matches('\0'), new_sop, "file meta follows the dataset");
        let item = &f.element(tags::REFERENCED_IMAGE_SEQUENCE).unwrap().items().unwrap()[0];
        assert_eq!(item.element(tags::REFERENCED_SOP_INSTANCE_UID).unwrap().to_str().unwrap().trim_end_matches('\0'), new_sop, "references follow");
        assert_eq!(item.element(tags::REFERENCED_SOP_CLASS_UID).unwrap().to_str().unwrap().trim_end_matches('\0'), CT, "standard UIDs are kept");
        assert!(item.element(tags::OPERATORS_NAME).is_err(), "nested identifiers go too");
        assert_eq!(s(tags::SOP_CLASS_UID), CT);
        assert!(s(tags::PATIENT_NAME).starts_with("ANON-") && s(tags::PATIENT_NAME) == s(tags::PATIENT_ID));
        assert_eq!((s(tags::PATIENT_IDENTITY_REMOVED).as_str(), s(tags::STUDY_DATE).as_str(), s(tags::PATIENT_SEX).as_str()), ("YES", "20260601", "M"));
        assert_eq!(s(tags::PATIENT_BIRTH_DATE), "");
        assert_eq!(s(tags::REFERRING_PHYSICIAN_NAME), "", "type 2 names are emptied, not dropped");
        assert!(f.element(Tag(0x0009, 0x1001)).is_err() && f.element(tags::STUDY_DESCRIPTION).is_err());
    }

    #[test]
    fn uids_are_stable_per_secret_and_reports_are_left_out() {
        assert_eq!(remap_uid("a", "1.2.3"), remap_uid("a", "1.2.3"));
        assert_ne!(remap_uid("a", "1.2.3"), remap_uid("b", "1.2.3"));
        assert_eq!(remap_uid("a", "1.2.840.10008.1.2.1"), "1.2.840.10008.1.2.1");
        assert!(deidentify(&sample("1.2.840.10008.5.1.4.1.1.88.11"), "a").unwrap().is_none());
    }
}
