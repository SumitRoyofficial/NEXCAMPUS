import os
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.graphics.shapes import Drawing, Rect, Polygon, PolyLine, Circle

import config


def _status_badge_paragraph(status, styles):
    normal = styles["Normal"]
    if status == "Verified":
        return Paragraph('<font name="ZapfDingbats" color="#16a34a">4</font> <font color="#16a34a"><b>Verified by Admin</b></font>', normal)
    if status == "Pending Verification":
        return Paragraph('<font color="#ca8a04"><b>[!] Pending Verification</b></font>', normal)
    if status == "Rejected":
        return Paragraph('<font name="ZapfDingbats" color="#dc2626">8</font> <font color="#dc2626"><b>Rejected by Admin</b></font>', normal)
    if status == "Submitted":
        return Paragraph('<font color="#2563eb"><b>Submitted (Awaiting Review)</b></font>', normal)
    return Paragraph('<font color="#64748b">Not Uploaded</font>', normal)


def _nexcampus_logo_drawing():
    d = Drawing(36, 36)
    d.add(Rect(1, 1, 34, 34, rx=8, ry=8, fillColor=colors.HexColor("#0b172a"), strokeColor=colors.HexColor("#34d399"), strokeWidth=1.6))
    d.add(Polygon([18, 29, 28, 24, 18, 19, 8, 24], fillColor=colors.HexColor("#38bdf8"), strokeWidth=0))
    d.add(PolyLine([11.5, 7.5, 11.5, 17, 24.5, 7.5, 24.5, 17], strokeColor=colors.white, strokeWidth=2.1))
    d.add(Circle(27.5, 20, 1.5, fillColor=colors.HexColor("#34d399"), strokeWidth=0))
    return d


def generate_application_pdf(user, application, doc_statuses, doc_names, approved_mode=False):
    os.makedirs(config.GENERATED_PDF_FOLDER, exist_ok=True)
    prefix = "APPROVED" if approved_mode else "APPLICATION"
    filename = f"{prefix}_{application['reference_number']}_{user['user_id']}.pdf"
    file_path = os.path.join(config.GENERATED_PDF_FOLDER, filename)

    doc = SimpleDocTemplate(
        file_path,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=14 * mm,
        bottomMargin=16 * mm,
    )
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "NexTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=2,
    )
    sub_style = ParagraphStyle(
        "NexSub",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#475569"),
        spaceAfter=10,
    )
    section_style = ParagraphStyle(
        "NexSection",
        parent=styles["Heading2"],
        fontSize=11.5,
        textColor=colors.HexColor("#1e40af"),
        spaceBefore=10,
        spaceAfter=6,
    )
    footer_style = ParagraphStyle(
        "NexFooter",
        parent=styles["Normal"],
        fontSize=8.5,
        textColor=colors.HexColor("#475569"),
        alignment=1,
    )

    elements = []

    brand_cell = Table(
        [[
            _nexcampus_logo_drawing(),
            Paragraph("<b>NEXCAMPUS</b><br/><font size=8.5 color='#94a3b8'>Next-Gen College Registration &amp; Verification Portal</font>",
                      ParagraphStyle("HdrL", parent=styles["Normal"], fontSize=16, textColor=colors.white)),
        ]],
        colWidths=[14 * mm, 91 * mm],
    )
    brand_cell.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    header_data = [[
        brand_cell,
        Paragraph(
            f"<b>Ref No:</b> {application['reference_number']}<br/>"
            f"<b>Status:</b> {application['status']}<br/>"
            f"<b>Submitted:</b> {application['submitted_at'] or 'Not Submitted'}",
            ParagraphStyle("HdrR", parent=styles["Normal"], fontSize=9, textColor=colors.HexColor("#e2e8f0"), alignment=2),
        ),
    ]]
    header_table = Table(header_data, colWidths=[105 * mm, 73 * mm])
    header_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    elements.append(header_table)
    elements.append(Spacer(1, 8))

    if approved_mode:
        elements.append(Paragraph(
            "<b>CONGRATULATIONS! YOUR APPLICATION HAS BEEN SUCCESSFULLY VERIFIED AND APPROVED BY THE NEXCAMPUS ADMINISTRATION.</b>",
            ParagraphStyle("AppBanner", parent=styles["Normal"], fontSize=10.5, textColor=colors.HexColor("#15803d"),
                           backColor=colors.HexColor("#dcfce7"), borderPadding=8, alignment=1),
        ))
        elements.append(Spacer(1, 6))
        elements.append(Paragraph(
            f"<b>[APPROVED STAMP]</b> &bull; Approved By: {application['approved_by'] or 'ADMIN'} &bull; Approval Date: {application['approved_at'] or datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            ParagraphStyle("Stamp", parent=styles["Normal"], fontSize=9, textColor=colors.HexColor("#166534"), alignment=1),
        ))
        elements.append(Spacer(1, 8))
    else:
        elements.append(Paragraph("Application Form Receipt", title_style))
        elements.append(Paragraph("Official student application summary generated from NEXCAMPUS database.", sub_style))

    elements.append(Paragraph("1. Personal &amp; Academic Details", section_style))
    personal_rows = [
        ["Applicant Full Name", application["full_name"], "User ID", user["user_id"]],
        ["Student ID", application["student_id"] or "-", "College Name", application["college_name"] or "-"],
        ["Father's Name", application["father_name"], "Mother's Name", application["mother_name"]],
        ["Date of Birth", application["dob"] or "-", "Caste Category", application["caste_category"] or "-"],
        ["H.S. Registration No.", application["hs_reg_no"], "H.S. Roll No.", application["hs_roll_no"]],
        ["Registered Phone", user["phone"], "Registered Gmail", user["gmail"]],
    ]
    t1 = Table(personal_rows, colWidths=[38 * mm, 51 * mm, 36 * mm, 53 * mm])
    t1.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f1f5f9")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    elements.append(t1)

    elements.append(Paragraph("2. Identity, Religion &amp; Bank Details", section_style))
    identity_rows = [
        ["Student Aadhaar", application["student_aadhaar"] or "-", "Student PAN", application["student_pan"] or "-"],
        ["Father Aadhaar", application["father_aadhaar"] or "-", "Father PAN", application["father_pan"] or "-"],
        ["Mother Aadhaar", application["mother_aadhaar"] or "-", "Mother PAN", application["mother_pan"] or "-"],
        ["Religions (S / F / M)", f"{application['student_religion']} / {application['father_religion']} / {application['mother_religion']}",
         "Ration Cards (S / F / M)", f"{application['student_ration_card']} / {application['father_ration_card']} / {application['mother_ration_card']}"],
        ["Voter ID (Optional)", f"S:{application['student_voter_id'] or '-'} | F:{application['father_voter_id'] or '-'} | M:{application['mother_voter_id'] or '-'}",
         "Bank &amp; Branch", f"{application['bank_name']} ({application['branch_name']})"],
        ["Account Number", application["bank_account_no"] or "-", "IFSC Code", application["ifsc_code"] or "-"],
    ]
    t2 = Table(identity_rows, colWidths=[36 * mm, 53 * mm, 36 * mm, 53 * mm])
    t2.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f1f5f9")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    elements.append(t2)

    elements.append(Paragraph("3. Document Verification Checklist", section_style))
    checklist_rows = [[
        Paragraph("<b>Document Name</b>", styles["Normal"]),
        Paragraph("<b>Verification Status</b>", styles["Normal"]),
    ]]
    for d in doc_names:
        status = doc_statuses.get(d, "Not Uploaded")
        checklist_rows.append([
            Paragraph(d, styles["Normal"]),
            _status_badge_paragraph(status, styles),
        ])

    t3 = Table(checklist_rows, colWidths=[95 * mm, 83 * mm])
    t3.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    elements.append(t3)

    elements.append(Spacer(1, 16))
    elements.append(Paragraph(
        "Presented by: DR. SUDHIR CHANDRA SUR INSTITUTE OF TECHNOLOGY AND SPORTS COMPLEX's 1st Year B.Tech in CSE Section D Students",
        footer_style,
    ))

    doc.build(elements)
    return file_path
