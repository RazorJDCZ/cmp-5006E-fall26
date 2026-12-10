"""English display values for bundled synthetic data and existing seed records."""

MAJORS = {
    "Ingeniería en Ciencias de la Computación": "Computer Science and Engineering",
    "Derecho": "Law",
    "Medicina": "Medicine",
    "Arquitectura": "Architecture",
    "Administración de Empresas": "Business Administration",
    "Psicología": "Psychology",
}
COURSES = {
    "Cálculo I": "Calculus I",
    "Programación I": "Programming I",
    "Física I": "Physics I",
    "Estadística": "Statistics",
    "Redacción Académica": "Academic Writing",
    "Ética": "Ethics",
    "Bases de Datos": "Databases",
    "Microeconomía": "Microeconomics",
}
SCHOLARSHIPS = {
    "Sin beca": "No scholarship",
    "Beca de excelencia académica (50 %)": "Academic excellence scholarship (50%)",
    "Beca socioeconómica (75 %)": "Need-based scholarship (75%)",
}
ABSENCES = {
    "Ninguno": "None",
    "Cita médica con certificado (2 faltas)": "Documented medical appointment (2 absences)",
    "Calamidad doméstica (3 faltas)": "Family emergency (3 absences)",
    "Representación deportiva (1 falta)": "University athletics (1 absence)",
}


def grade_labels(grades: str) -> str:
    entries = []
    for entry in grades.split("; "):
        course, separator, grade = entry.partition(": ")
        entries.append(COURSES.get(course, course) + separator + grade)
    return "; ".join(entries)
