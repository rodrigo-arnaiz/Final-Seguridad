from flask import Flask, render_template, redirect, url_for, request, flash
from models import db, User, Product
from forms import LoginForm, ProductForm
from flask_login import LoginManager, login_user, logout_user, login_required
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = "clave-super-secreta"
app.config['WTF_CSRF_ENABLED'] = False   # ← DESACTIVA CSRF SOLO PARA ZAP

app.config['SQLALCHEMY_DATABASE_URI'] = "sqlite:///database.db"
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)

# ───────────────────────────────
#        LOGIN MANAGER
# ───────────────────────────────

login_manager = LoginManager()
login_manager.login_view = "login"
login_manager.init_app(app)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# ───────────────────────────────
#             RUTAS
# ───────────────────────────────

@app.route("/")
def index():
    return redirect(url_for("login"))


# ───────────────────────────────
#             LOGIN
# ───────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()

    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()

        if user and user.check_password(form.password.data):
            login_user(user)
            return redirect(url_for("home"))
        else:
            flash("Credenciales incorrectas", "danger")

    return render_template("login.html", form=form)


@app.route("/logout")
def logout():
    logout_user()
    return redirect(url_for("login"))


@app.route("/home")
@login_required
def home():
    return render_template("home.html")


# ───────────────────────────────
#        CRUD Productos
# ───────────────────────────────

@app.route("/products")
@login_required
def products():
    items = Product.query.all()
    return render_template("products.html", products=items)


@app.route("/products/create", methods=["GET", "POST"])
@login_required
def create_product():
    form = ProductForm()

    if form.validate_on_submit():
        prod = Product(
            name=form.name.data,
            price=form.price.data,
            stock=form.stock.data
        )
        db.session.add(prod)
        db.session.commit()
        return redirect(url_for("products"))

    return render_template("product_form.html", form=form)


@app.route("/products/<int:id>/edit", methods=["GET", "POST"])
@login_required
def edit_product(id):
    prod = Product.query.get_or_404(id)
    form = ProductForm(obj=prod)

    if form.validate_on_submit():
        form.populate_obj(prod)
        db.session.commit()
        return redirect(url_for("products"))

    return render_template("product_form.html", form=form)


@app.route("/products/<int:id>/delete")
@login_required
def delete_product(id):
    prod = Product.query.get_or_404(id)
    db.session.delete(prod)
    db.session.commit()
    return redirect(url_for("products"))


# ───────────────────────────────
#       Inicialización de DB
# ───────────────────────────────

if __name__ == "__main__":
    with app.app_context():

        # Ruta real donde Flask guarda la base de datos
        db_path = os.path.join(app.instance_path, "database.db")

        # Si no existe la DB, crearla
        if not os.path.exists(db_path):
            db.create_all()

        # Crear usuario admin solo si no existe
        if not User.query.filter_by(email="admin@test.com").first():
            admin = User(email="admin@test.com")
            admin.set_password("1234")
            db.session.add(admin)
            db.session.commit()

    app.run(debug=True)

