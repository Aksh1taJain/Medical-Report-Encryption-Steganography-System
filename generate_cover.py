import random

sections = [
    "Patient checkup completed",
    "Lab test scheduled",
    "Prescription updated",
    "Medication administered",
    "Vitals recorded",
    "Doctor consultation done",
    "X-ray conducted",
    "MRI scheduled",
    "Blood sample collected",
    "Patient history reviewed",
    "Emergency drill conducted",
    "Sanitization performed",
    "Staff briefing completed",
    "Appointment confirmed",
    "Follow-up arranged",
    "Patient counseling session",
    "Telemedicine call completed",
    "Vaccination recorded",
    "Diet plan updated",
    "Therapy session done",
]

cover_lines = []
for i in range(8000):
    section = random.choice(sections)
    value = random.randint(1, 100)  # adds variety
    cover_lines.append(f"Line {i+1}: {section}, record ID {1000+i}, metric {value}")

cover_text = "\n".join(cover_lines)

with open("cover_text.txt", "w", encoding="utf-8") as f:
    f.write(cover_text)

print("cover_text.txt created with 2000 unique lines!")
