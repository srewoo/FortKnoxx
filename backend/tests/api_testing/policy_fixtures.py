"""Fixture apps for the intended-policy tests: per framework one route that is guarded and
ownership-filtered (``/orders``), one guarded without ownership (``/invoices``) and one
unguarded (``/notes``)."""

from __future__ import annotations

import textwrap
from pathlib import Path

APPS: dict[str, dict[str, str]] = {
"express": {"app.js": '''
const express = require('express');
const app = express();
const { isLoggedIn } = require('./auth');
const orders = require('./orders');
app.get('/orders/:orderId', isLoggedIn, orders.show);
app.get('/invoices/:invoiceId', isLoggedIn, (req, res) => {
  Invoice.findOne({ _id: req.params.invoiceId }).then(i => res.json(i));
});
app.get('/notes/:noteId', (req, res) => { Note.findById(req.params.noteId).then(n => res.json(n)); });
''', "orders.js": '''
exports.show = (req, res) => {
  Order.findOne({ _id: req.params.orderId, owner: req.user._id }).then(o => res.json(o));
};
'''},
"flask": {"app.py": '''
from flask import Flask
from flask_login import login_required, current_user
app = Flask(__name__)

@app.route("/orders/<int:order_id>")
@login_required
def order(order_id):
    return Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()

@app.route("/invoices/<int:invoice_id>")
@login_required
def invoice(invoice_id):
    return Invoice.query.get(invoice_id)

@app.route("/notes/<int:note_id>")
def note(note_id):
    return Note.query.get(note_id)
'''},
"fastapi": {"main.py": '''
from fastapi import FastAPI, Depends
app = FastAPI()

@app.get("/orders/{order_id}")
def order(order_id: int, user=Depends(get_current_user)):
    return db.query(Order).filter(Order.id == order_id, Order.owner_id == user.id).first()

@app.get("/invoices/{invoice_id}")
def invoice(invoice_id: int, user=Depends(get_current_user)):
    return db.query(Invoice).get(invoice_id)

@app.get("/notes/{note_id}")
def note(note_id: int):
    return db.query(Note).get(note_id)
'''},
"django": {"urls.py": '''
from django.urls import path
from . import views
urlpatterns = [
    path("orders/<int:order_id>/", views.order),
    path("invoices/<int:invoice_id>/", views.invoice),
    path("notes/<int:note_id>/", views.note),
]
''', "views.py": '''
from django.contrib.auth.decorators import login_required

@login_required
def order(request, order_id):
    return Order.objects.get(pk=order_id, user=request.user)

@login_required
def invoice(request, invoice_id):
    return Invoice.objects.get(pk=invoice_id)

def note(request, note_id):
    return Note.objects.get(pk=note_id)
'''},
"spring": {"src/main/java/app/Ctl.java": '''
package app;
@RestController
public class Ctl {
  @GetMapping("/orders/{orderId}")
  @PreAuthorize("isAuthenticated()")
  public Order order(@PathVariable Long orderId, Principal principal) {
    return repo.findByIdAndOwner(orderId, principal.getName());
  }
  @GetMapping("/invoices/{invoiceId}")
  @PreAuthorize("isAuthenticated()")
  public Invoice invoice(@PathVariable Long invoiceId) {
    return repo.findById(invoiceId).get();
  }
  @GetMapping("/notes/{noteId}")
  public Note note(@PathVariable Long noteId) {
    return notes.findById(noteId).get();
  }
}
'''},
"nestjs": {"src/orders.controller.ts": '''
@Controller()
export class OrdersController {
  @Get('/orders/:orderId')
  @UseGuards(AuthGuard)
  show(@Param('orderId') id: string, @Req() req) {
    return this.repo.findOne({ where: { id, ownerId: req.user.id } });
  }
  @Get('/invoices/:invoiceId')
  @UseGuards(AuthGuard)
  inv(@Param('invoiceId') id: string) {
    return this.repo.findOne({ where: { id } });
  }
  @Get('/notes/:noteId')
  note(@Param('noteId') id: string) {
    return this.repo.findOne({ where: { id } });
  }
}
'''},
"go": {"main.go": '''
package main
import "github.com/gin-gonic/gin"
func main() {
  r := gin.Default()
  r.GET("/orders/:orderId", AuthRequired(), getOrder)
  r.GET("/invoices/:invoiceId", AuthRequired(), getInvoice)
  r.GET("/notes/:noteId", getNote)
}
func getOrder(c *gin.Context) {
  uid := c.GetString("user")
  db.Where("id = ? AND user_id = ?", c.Param("orderId"), uid).First(&o)
}
func getInvoice(c *gin.Context) {
  db.First(&inv, c.Param("invoiceId"))
}
func getNote(c *gin.Context) {
  db.First(&n, c.Param("noteId"))
}
'''},
"rails": {"config/routes.rb": '''
Rails.application.routes.draw do
  get '/orders/:order_id', to: 'orders#show'
  get '/invoices/:invoice_id', to: 'invoices#show'
  get '/notes/:note_id', to: 'notes#show'
end
''', "app/controllers/orders_controller.rb": '''
class OrdersController < ApplicationController
  before_action :authenticate_user!
  def show
    @order = current_user.orders.find(params[:order_id])
  end
end
''', "app/controllers/invoices_controller.rb": '''
class InvoicesController < ApplicationController
  before_action :authenticate_user!
  def show
    @invoice = Invoice.find(params[:invoice_id])
  end
end
''', "app/controllers/notes_controller.rb": '''
class NotesController < ApplicationController
  def show
    @note = Note.find(params[:note_id])
  end
end
'''},
}


def write_app(root: Path, files: dict[str, str]) -> str:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content))
    return str(root)


EXTRA: dict[str, dict[str, str]] = {
    "spring_roles": {"src/main/java/app/Admin.java": '''
        package app;
        @RestController
        public class Admin {
          @DeleteMapping("/admin/users/{userId}")
          @PreAuthorize("hasRole('ADMIN')")
          public void drop(@PathVariable Long userId) { users.deleteById(userId); }
        }
    '''},
    "nest_public": {"src/pub.controller.ts": '''
        @Controller()
        export class PubController {
          @Public()
          @Get('/health/{checkId}')
          check(@Param('checkId') id: string) { return 'ok'; }
          @Roles('manager', 'admin')
          @Get('/reports/:reportId')
          report(@Param('reportId') id: string) { return id; }
        }
    '''},
    "flask_roles": {"app.py": '''
        from flask import Flask
        app = Flask(__name__)

        @app.route("/admin/users/<int:user_id>", methods=["DELETE"])
        @roles_required("admin")
        def drop(user_id):
            return "x"
    '''},
    "casbin": {
        "policy.csv": "p, admin, /ledger/*, GET\np, clerk, /ledger/:entryId, GET\n",
        "app.js": "const express = require('express');\nconst app = express();\n"
                  "app.get('/ledger/:entryId', (req, res) => { res.json({}); });\n",
    },
    "rego": {
        "authz.rego": '''package httpapi.authz
        default allow = false
        allow {
          input.method == "GET"
          startswith(input.path, "/ledger")
          "auditor" in input.user.roles
        }
        ''',
        "app.js": "const express = require('express');\nconst app = express();\n"
                  "app.get('/ledger/:entryId', (req, res) => { res.json({}); });\n",
    },
}
